"""Preflight for the Module 4 benchmark.

A benchmark that starts on a half-ready machine does not fail loudly. It
produces numbers. A containerised scanner pointed at an unreachable target
finishes quickly and reports nothing found, and that output is
indistinguishable from a target that genuinely has no vulnerabilities. One
of those is a research finding; the other is a broken experiment. This
module exists so that the difference is settled before any measurement is
taken, rather than argued about afterwards.

Every check answers a question that, if left unasked, could silently corrupt
a result: is Docker actually running, is each target actually reachable,
does each target actually serve the OpenAPI document its adapters will be
driven from, and does each answer key actually exist and parse.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import httpx

from bench.config import BenchConfig, BenchConfigError, Target, load_config

#: Widths chosen so the status column stays aligned in a narrow terminal.
_LABEL_WIDTH = 46


class _Report:
    """Accumulates check results and remembers whether any of them failed."""

    def __init__(self) -> None:
        self.failed = False

    def ok(self, label: str, detail: str = "") -> None:
        self._emit("PASS", label, detail)

    def fail(self, label: str, detail: str = "") -> None:
        self.failed = True
        self._emit("FAIL", label, detail)

    def skip(self, label: str, detail: str = "") -> None:
        self._emit("SKIP", label, detail)

    @staticmethod
    def _emit(status: str, label: str, detail: str) -> None:
        line = f"  [{status}] {label.ljust(_LABEL_WIDTH)}"
        print(f"{line} {detail}".rstrip())


def check_docker(report: _Report) -> None:
    """Confirm the Docker daemon is reachable, not merely installed.

    Docker Desktop being installed proves nothing: the daemon is a separate
    process that is frequently not running. Asking for the *server* version
    forces an actual round trip to the daemon, which a version string from
    the client alone would not.
    """
    try:
        completed = subprocess.run(
            ["docker", "version", "--format", "{{.Server.Version}}"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except FileNotFoundError:
        report.fail("Docker daemon", "'docker' is not on PATH")
        return
    except subprocess.TimeoutExpired:
        report.fail("Docker daemon", "'docker version' timed out after 30s")
        return

    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip().splitlines()
        reason = detail[0] if detail else "daemon did not respond"
        report.fail("Docker daemon", f"not running ({reason})")
        return

    report.ok("Docker daemon", f"server {completed.stdout.strip()}")


def check_output_dir(report: _Report, config: BenchConfig) -> None:
    """Confirm the results directory exists and can actually be written to."""
    directory = Path(config.run.output_dir)
    probe = directory / ".write-probe"
    try:
        directory.mkdir(parents=True, exist_ok=True)
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
    except OSError as exc:
        report.fail("Output directory", f"{directory}: {exc.strerror}")
        return
    report.ok("Output directory", f"{directory.resolve()}")


def check_target(report: _Report, config: BenchConfig, target: Target) -> None:
    """Confirm one target is up, serving a spec, and has an answer key."""
    timeout = config.run.request_timeout

    try:
        response = httpx.get(target.health_url, timeout=timeout)
    except httpx.RequestError as exc:
        report.fail(
            f"{target.name}: reachable", f"{target.health_url} ({type(exc).__name__})"
        )
        return
    if response.status_code != 200:
        report.fail(
            f"{target.name}: reachable",
            f"{target.health_url} returned HTTP {response.status_code}",
        )
        return
    report.ok(f"{target.name}: reachable", target.base_url)

    try:
        spec_response = httpx.get(target.openapi_url, timeout=timeout)
        spec = spec_response.json()
    except (httpx.RequestError, ValueError) as exc:
        report.fail(f"{target.name}: OpenAPI spec", f"{target.openapi_url} ({exc})")
        return
    paths = spec.get("paths") if isinstance(spec, dict) else None
    if not paths:
        report.fail(
            f"{target.name}: OpenAPI spec", f"{target.openapi_url} declares no paths"
        )
    else:
        report.ok(f"{target.name}: OpenAPI spec", f"{len(paths)} paths")

    answer_key = Path(target.ground_truth)
    if not answer_key.is_file():
        report.fail(f"{target.name}: ground truth", f"{answer_key} not found")
        return
    try:
        manifest = json.loads(answer_key.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        report.fail(f"{target.name}: ground truth", f"{answer_key}: {exc}")
        return
    graded = [
        endpoint
        for endpoint in manifest.get("endpoints", [])
        if endpoint.get("label") in ("vulnerable", "secure")
    ]
    if not graded:
        report.fail(
            f"{target.name}: ground truth", f"{answer_key} labels no graded endpoints"
        )
        return
    vulnerable = sum(1 for item in graded if item["label"] == "vulnerable")
    report.ok(
        f"{target.name}: ground truth",
        f"{len(graded)} graded ({vulnerable} vulnerable)",
    )

    # Not a pass/fail condition -- it is a value a later step depends on, and
    # seeing it now is how a container-addressing mistake gets caught early.
    report.skip(
        f"{target.name}: container address", f"{target.container_base_url} (used in 4.5+)"
    )


def summarise_tools(config: BenchConfig) -> None:
    """Print the entrant list so the comparison's shape is visible up front."""
    print("\nEntrants")
    for tool in config.tools:
        state = "enabled" if tool.enabled else "pending adapter"
        scoring = "scored" if tool.scored else "NOT scored"
        detail = f"{tool.kind}, {scoring}, {state}"
        print(f"  - {tool.name.ljust(16)} {detail}")
        if tool.description:
            print(f"    {tool.description}")


def run_check(config_path: str | None = None) -> int:
    """Run every preflight check. Returns 0 if all passed, 1 otherwise."""
    try:
        config = load_config(config_path)
    except BenchConfigError as exc:
        print(f"ERROR: {exc}")
        return 2

    print(f"Benchmark preflight -- {config.source}\n")
    print("Environment")
    report = _Report()
    check_docker(report)
    check_output_dir(report, config)

    print("\nTargets")
    targets = config.enabled_targets()
    if not targets:
        report.fail("Enabled targets", "every target in bench.toml is disabled")
    for target in targets:
        check_target(report, config, target)
    for target in config.targets:
        if not target.enabled:
            report.skip(f"{target.name}: disabled", target.description)

    summarise_tools(config)

    print()
    if report.failed:
        print("PREFLIGHT FAILED -- fix the items marked FAIL before benchmarking.")
        return 1
    print(f"Preflight passed. Repeats per run: {config.run.repeats}.")
    return 0