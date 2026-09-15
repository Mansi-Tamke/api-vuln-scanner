"""`python -m bench run` -- executing tools and scoring what they produce.

The loop is deliberately dull: for each tool, for each repeat, check the
fixture, run the adapter, save the normalised run, score it with the shared
scorer, save the score. Nothing tool-specific happens here, and nothing
tool-specific should ever be added here. The moment this file starts making
exceptions for one entrant, the comparison stops being one.

The fixture check is the part that earns its place. Several entrants delete
objects, and a tool that scans an emptied target reports nothing found --
output indistinguishable from a genuinely clean system. Verifying the
declared objects before every measurement turns that silent corruption into
a loud refusal.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import httpx

from bench.adapters import AdapterContext, AdapterError, get_adapter
from bench.config import BenchConfigError, load_config
from bench.credentials import CredentialError, scanner_settings
from bench.fixture import FixtureError, declared_objects, reset_target, verify_fixture
from bench.normalize import EndpointResolver, NormalizationError, save_run
from bench.score import ScoringError, build_score, load_manifest, save_score

_HEADER = (
    f"{'tool':<16}{'rep':>4}{'TP':>4}{'FP':>4}{'TN':>4}{'FN':>4}"
    f"{'precision':>11}{'recall':>9}{'f1':>8}{'det-only f1':>13}"
    f"{'requests':>10}{'seconds':>9}"
)


def _rate(value: float | None) -> str:
    """Render a rate, or a dash where it is undefined rather than zero."""
    return "     --" if value is None else f"{value:7.3f}"


def _ensure_fixture(
    settings: dict,
    config,
    target,
    manifest: dict,
    label: str,
) -> str:
    """Make the target ready to be measured, or explain why it is not.

    Returns a short status describing what had to be done, which is recorded
    with the run so a reader can tell a measurement taken on a pristine
    fixture from one taken after a repair.
    """
    missing = verify_fixture(
        settings, target.base_url, manifest, config.run.request_timeout
    )
    if not missing:
        return "intact"

    if not config.run.reset_command:
        raise FixtureError(
            f"the target is missing objects {', '.join(missing)} that "
            f"{target.ground_truth} declares. A previous tool deleted them, and "
            f"measuring {label} now would score it against a different system. "
            f"Restart the target, or set reset_command in bench.toml."
        )

    reset_target(
        config.run.reset_command,
        target.health_url,
        config.run.reset_wait_seconds,
        config.run.request_timeout,
    )
    still_missing = verify_fixture(
        settings, target.base_url, manifest, config.run.request_timeout
    )
    if still_missing:
        raise FixtureError(
            f"objects {', '.join(still_missing)} are still missing after "
            f"running the reset command; the fixture cannot be restored"
        )
    return f"repaired before this repeat (was missing {', '.join(missing)})"


def run_benchmark(
    config_path: str | None,
    tool_names: list[str],
    target_name: str,
    repeats: int | None = None,
) -> int:
    try:
        config = load_config(config_path)
        target = config.target(target_name)
        selected = (
            [config.tool(name) for name in tool_names]
            if tool_names
            else list(config.enabled_tools())
        )
    except BenchConfigError as exc:
        print(f"ERROR: {exc}")
        return 2

    if not target.enabled:
        print(f"ERROR: target {target.name!r} is disabled in bench.toml")
        return 2
    if not selected:
        print("ERROR: no tools selected, and no enabled tools in bench.toml")
        return 2

    try:
        spec = httpx.get(
            target.openapi_url, timeout=config.run.request_timeout
        ).json()
        resolver = EndpointResolver.from_spec(spec)
    except (httpx.RequestError, ValueError, NormalizationError) as exc:
        print(f"ERROR: could not read {target.openapi_url}: {exc}")
        print("       is the target running?")
        return 2

    try:
        manifest = load_manifest(target.ground_truth)
        settings = scanner_settings()
    except (ScoringError, CredentialError) as exc:
        print(f"ERROR: {exc}")
        return 2

    total_repeats = repeats if repeats is not None else config.run.repeats
    output_dir = Path(config.run.output_dir)
    objects = declared_objects(manifest)

    print(f"Benchmark run -- target {target.name} ({target.base_url})")
    print(
        f"Manifest {manifest.get('manifest_version')}, "
        f"{total_repeats} repeat(s) per tool, "
        f"{len(objects)} fixture object(s) verified before each"
    )
    if config.run.reset_command:
        print(f"Reset command: {config.run.reset_command}")
    print()
    print(_HEADER)
    print("-" * len(_HEADER))

    failures = 0
    for tool in selected:
        try:
            adapter = get_adapter(tool.name)
        except AdapterError as exc:
            failures += 1
            print(f"{tool.name:<16}  SKIPPED -- {exc}")
            continue

        for repeat in range(1, total_repeats + 1):
            try:
                fixture_status = _ensure_fixture(
                    settings, config, target, manifest, tool.name
                )
            except FixtureError as exc:
                failures += 1
                print(f"{tool.name:<16}{repeat:>4}  FIXTURE -- {exc}")
                # Every later repeat would fail the same way. Stop this tool
                # rather than printing the same paragraph five times.
                break

            context = AdapterContext(
                config=config,
                target=target,
                tool=tool,
                resolver=resolver,
                repeat=repeat,
            )
            try:
                result = adapter(context)
            except AdapterError as exc:
                failures += 1
                print(f"{tool.name:<16}{repeat:>4}  FAILED -- {exc}")
                continue

            # The fixture's condition is part of the measurement's
            # provenance, so it travels with the run rather than scrolling
            # past in a terminal.
            record = replace(
                result.run,
                notes=result.run.notes + (f"fixture: {fixture_status}",),
            )

            save_run(record, output_dir)
            try:
                score = build_score(record, manifest, coverage=result.coverage)
            except ScoringError as exc:
                failures += 1
                print(f"{tool.name:<16}{repeat:>4}  UNSCORED -- {exc}")
                continue
            save_score(score, output_dir)

            as_run = score["as_run"]
            requests = record.requests_issued
            print(
                f"{tool.name:<16}{repeat:>4}"
                f"{as_run['true_positives']:>4}{as_run['false_positives']:>4}"
                f"{as_run['true_negatives']:>4}{as_run['false_negatives']:>4}"
                f"{_rate(as_run['precision']):>11}{_rate(as_run['recall']):>9}"
                f"{_rate(as_run['f1']):>8}"
                f"{_rate(score['detection_only']['f1']):>13}"
                f"{(requests if requests is not None else '--'):>10}"
                f"{record.duration_seconds:>9.1f}"
            )

    print()
    print(f"Runs written to   {(output_dir / 'runs').resolve()}")
    print(f"Scores written to {(output_dir / 'scores').resolve()}")
    if failures:
        print(f"\n{failures} run(s) did not complete.")
        return 1
    return 0
