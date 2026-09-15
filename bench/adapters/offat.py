"""Adapter for OWASP OFFAT -- the purpose-built API security tester.

OFFAT is the fair head-to-head in this comparison. Unlike a general-purpose
web scanner it is built for APIs, consumes OpenAPI specifications, and ships
tests named for the OWASP API Top 10 including BOLA. Beating it, if this
project beats it, is a claim worth making; losing to it would be worth
knowing before a reviewer discovers it.

Two profiles are run, because one of them would misrepresent the tool:

* 'offat' is the tool out of the box: spec, credentials, nothing else.
* 'offat-assisted' additionally supplies the test-data configuration that
  activates OFFAT's two-actor "Broken Access Control" test, which never
  fires without it. This is the most favourable configuration OFFAT can be
  given, and reporting only the default run would understate it.

The assisted profile also produces the more interesting finding. OFFAT's
access-control test requires the tester to declare, per actor, a list of
endpoint patterns that actor should not be able to reach. In other words it
must be handed the authorization policy before it can check the
authorization policy. And because that list is scoped to endpoint paths, it
can express "a standard user must not reach /admin/*" but cannot express
"alice may read document 101 and must not read document 103" -- the two
requests are the same endpoint. Function-level flaws are therefore reachable
for it and object-level flaws structurally are not, however generously it is
configured.

Note on duplication: bench/adapters/zap.py carries its own copies of the
credential helpers this module imports from bench.credentials. ZAP's adapter
was working and in use when this module was written, and rewriting a
component the results already depend on is not worth the risk mid-study. The
two should be reconciled in the cleanup step.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from time import perf_counter

from bench.adapters import AdapterContext, AdapterError, AdapterResult
from bench.classify import classify
from bench.credentials import (
    CredentialError,
    assert_token_works,
    header_value,
    mint_token,
    scanner_settings,
)
from bench.normalize import (
    NormalisedFinding,
    ToolRun,
    UnmappedFinding,
    utc_now_iso,
)

#: Tool name suffix selecting the assisted profile.
_ASSISTED = "assisted"

#: The identity OFFAT's default profile scans as. A standard user: on a
#: vulnerable endpoint this is the caller whose success is the violation.
_PRIMARY_IDENTITY = "alice"

#: Identities given to the assisted profile's two-actor test. OFFAT's
#: validator requires the first actor to be keyed literally 'actor1'.
_ACTORS = ("alice", "guest")

#: Endpoint patterns the assisted profile declares off-limits to those
#: actors. Path-scoped, because that is the only granularity OFFAT's test
#: supports -- which is itself the finding. Both the vulnerable admin paths
#: and their secure control twins are listed, so the control twins get a
#: genuine opportunity to produce a false positive rather than being
#: excluded from the test.
_UNAUTHORIZED_PATTERNS = ("/vulnerable/admin/", "/secure/admin/")

#: OFFAT exits 0 on success. It is a local process, not a container.
_SUCCESS_EXIT_CODES = (0,)

_TIMEOUT_SECONDS = 1800


def _executable() -> Path:
    """The offat entry point in its own isolated environment.

    OFFAT lives in .venv-offat rather than the project environment because
    it pins its own aiohttp, pyyaml and jsonschema versions, and breaking a
    working scanner environment to measure a competitor would be a poor
    trade.
    """
    for candidate in (
        Path(".venv-offat/Scripts/offat.exe"),
        Path(".venv-offat/bin/offat"),
    ):
        if candidate.is_file():
            return candidate
    raise AdapterError(
        "offat not found in .venv-offat; create it with:\n"
        "       python -m venv .venv-offat\n"
        "       .venv-offat\\Scripts\\python.exe -m pip install offat"
    )


def _child_environment() -> dict[str, str]:
    """Environment for OFFAT, forcing UTF-8 on its captured output.

    OFFAT decorates its summary table with tick and emoji characters. When
    its output goes to a console Windows copes; when it is captured through
    a pipe -- which this adapter does, because the console output is kept as
    evidence -- Python defaults the child's encoding to the legacy code
    page, which has no such characters, and OFFAT dies mid-print with a
    UnicodeEncodeError after its report is already written. Forcing UTF-8
    removes an entirely cosmetic failure that would otherwise cost a row in
    the results table.
    """
    environment = dict(os.environ)
    environment["PYTHONIOENCODING"] = "utf-8"
    environment["PYTHONUTF8"] = "1"
    return environment


def _is_assisted(tool_name: str) -> bool:
    return tool_name.endswith(_ASSISTED)


def _write_actor_config(path: Path, settings: dict, timeout: float) -> list[str]:
    """Write the test-data configuration activating OFFAT's BAC test.

    The tokens written here belong to an in-memory testbed with credentials
    published in this repository's own README, and they die when the testbed
    restarts. They are recorded rather than redacted so the run is fully
    reproducible from committed evidence.
    """
    lines = [
        "# Generated by bench/adapters/offat.py -- do not edit by hand.",
        "#",
        "# This file is what activates OFFAT's two-actor Broken Access",
        "# Control test. Note what it requires: a per-actor list of endpoint",
        "# patterns that actor must not reach. The tool has to be told the",
        "# authorization policy in order to test the authorization policy,",
        "# and the list is scoped to paths, so object-level rules cannot be",
        "# expressed in it at all.",
        "actors:",
    ]
    used: list[str] = []
    for index, name in enumerate(_ACTORS, start=1):
        token = mint_token(settings, name, timeout)
        value = header_value(settings, token)
        assert_token_works(settings, value, timeout)
        used.append(name)
        lines.append(f"  - actor{index}:")
        lines.append("      request_headers:")
        lines.append("        - name: Authorization")
        lines.append(f"          value: {value}")
        lines.append("      unauthorized_endpoints:")
        for pattern in _UNAUTHORIZED_PATTERNS:
            lines.append(f"        - '{pattern}'")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return used


def _normalise_results(payload: dict, resolver):
    """Convert OFFAT's result records into normalised findings.

    A result is a finding when OFFAT marks it vulnerable. Results carrying a
    non-empty data_leak are recorded separately as findings of some other
    class: they are real observations about the target, but they are not
    claims about authorization and must not be scored as though they were.
    """
    findings: dict[tuple[str, str], NormalisedFinding] = {}
    unmapped: dict[tuple[str, str], UnmappedFinding] = {}
    results = payload.get("results", [])

    for result in results:
        test_name = result.get("test_name", "")
        endpoint = result.get("endpoint", "")
        method = (result.get("method") or "GET").upper()
        is_vulnerable = bool(result.get("vulnerable"))
        leaked = bool(result.get("data_leak"))

        if not (is_vulnerable or leaked):
            continue

        key = resolver.key(method, endpoint) if endpoint else None
        if key is None:
            unmapped.setdefault(
                (test_name, f"{method} {endpoint}"),
                UnmappedFinding(
                    raw_endpoint=endpoint,
                    method=method,
                    native_id=result.get("response_filter", ""),
                    native_name=test_name,
                    reason="path not present in the target's OpenAPI document",
                ),
            )
            continue

        if is_vulnerable:
            name, vulnerability_class = test_name, classify(
                test_name, result.get("vuln_details")
            )
        else:
            # Data exposure is a finding about something other than
            # authorization, and is kept out of the graded set.
            name, vulnerability_class = "Data Exposure", None

        findings.setdefault(
            (name, key),
            NormalisedFinding(
                endpoint_key=key,
                method=method,
                path_template=key.split(" ", 1)[1],
                raw_endpoint=result.get("url", endpoint),
                vulnerability_class=vulnerability_class,
                native_id=str(result.get("response_status_code", "")),
                native_name=name,
                severity=None,
                confidence=None,
                # Every OFFAT result carries the reproducing curl command
                # and the response body that triggered it.
                has_evidence=bool(result.get("curl_command")),
            ),
        )

    return tuple(findings.values()), tuple(unmapped.values()), len(results)


def run(context: AdapterContext) -> AdapterResult:
    try:
        settings = scanner_settings()
        timeout = context.config.run.request_timeout
        primary = mint_token(settings, _PRIMARY_IDENTITY, timeout)
        primary_header = header_value(settings, primary)
        assert_token_works(settings, primary_header, timeout)
    except CredentialError as exc:
        raise AdapterError(str(exc)) from exc

    work_dir = Path(context.config.run.output_dir) / "offat"
    work_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{context.tool.name}-{context.target.name}-r{context.repeat:02d}"
    report_path = work_dir / f"{stem}.json"
    stdout_path = work_dir / f"{stem}-stdout.txt"

    assisted = _is_assisted(context.tool.name)
    actors: list[str] = []

    command = [
        str(_executable()),
        "-f",
        context.target.base_url + context.target.openapi_path,
        # OFFAT builds its base URL from the spec's `servers` block, which
        # FastAPI does not emit. Without this it stops at parse time. A
        # configuration quirk, not a capability gap.
        "--server",
        context.target.base_url,
        "-H",
        f"Authorization: {primary_header}",
        "-o",
        str(report_path),
        "-of",
        "json",
        "-rl",
        "50",
    ]

    if assisted:
        config_path = work_dir / f"{stem}-actors.yaml"
        try:
            actors = _write_actor_config(config_path, settings, timeout)
        except CredentialError as exc:
            raise AdapterError(str(exc)) from exc
        command += ["-tdc", str(config_path)]

    started_at = utc_now_iso()
    clock = perf_counter()
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_child_environment(),
            timeout=_TIMEOUT_SECONDS,
        )
    except FileNotFoundError as exc:
        raise AdapterError(f"could not execute {command[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise AdapterError(
            f"OFFAT did not finish within {_TIMEOUT_SECONDS}s"
        ) from exc
    duration = perf_counter() - clock
    finished_at = utc_now_iso()

    stdout_path.write_text(
        completed.stdout + "\n" + completed.stderr, encoding="utf-8"
    )

    if completed.returncode not in _SUCCESS_EXIT_CODES:
        tail = (completed.stderr or completed.stdout).strip().splitlines()
        raise AdapterError(
            f"OFFAT exited {completed.returncode}: "
            f"{tail[-1] if tail else 'no output'} (see {stdout_path})"
        )

    try:
        payload = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AdapterError(f"could not read {report_path}: {exc}") from exc

    findings, unmapped, executed = _normalise_results(payload, context.resolver)

    notes = [
        f"authenticated as {_PRIMARY_IDENTITY} (verified before scanning)",
        f"profile: {'assisted (two-actor BAC test enabled)' if assisted else 'default (out of the box)'}",
        f"test cases executed: {executed}",
        f"console output: {stdout_path}",
    ]
    if assisted:
        notes += [
            f"actors supplied: {', '.join(actors)}",
            "unauthorized endpoint patterns supplied: "
            + ", ".join(_UNAUTHORIZED_PATTERNS),
            "OFFAT's BAC test requires the authorization policy as input, and "
            "expresses it per path, so object-level rules cannot be stated",
        ]
    else:
        notes.append(
            "the two-actor Broken Access Control test does not run without a "
            "test-data configuration"
        )

    record = ToolRun(
        tool=context.tool.name,
        tool_version=_offat_version(),
        tool_kind=context.tool.kind,
        tool_image="",
        target=context.target.name,
        target_base_url=context.target.base_url,
        invocation=" ".join(
            "Authorization: <redacted>" if part.startswith("Authorization: ") else part
            for part in command
        ),
        started_at=started_at,
        finished_at=finished_at,
        duration_seconds=duration,
        exit_code=completed.returncode,
        # Each OFFAT result record corresponds to one HTTP request, which
        # makes this directly comparable to the scanner's evidence-line count.
        requests_issued=executed,
        findings=findings,
        unmapped=unmapped,
        notes=tuple(notes),
        repeat=context.repeat,
    )

    # OFFAT declares no coverage block, so its true negatives are assumed
    # rather than earned, and the score document will say so.
    return AdapterResult(run=record, coverage=None)


def _offat_version() -> str:
    """The installed OFFAT version, for the reproducibility record."""
    try:
        completed = subprocess.run(
            [str(_executable()), "-v"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_child_environment(),
            timeout=60,
        )
    except (AdapterError, OSError, subprocess.TimeoutExpired):
        return "unknown"
    text = (completed.stdout + completed.stderr).strip().splitlines()
    return text[-1].strip() if text else "unknown"
