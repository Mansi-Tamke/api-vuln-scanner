"""Adapter for this project's own scanner -- the benchmark's control row.

This adapter exists to test the harness, not the scanner. The scanner's
accuracy against the testbed was already measured in Module 2, by the
scanner's own evaluate command. If the harness cannot reproduce those
figures, the harness is wrong, and every competitor row it later produces is
worthless. A known answer, recomputed by a different path, is the only way to
tell a broken instrument from an interesting result -- and once competitor
numbers exist, the two become indistinguishable.

Two choices here deny this project's own tool an advantage it would
otherwise get for free:

* It is launched as a subprocess, exactly as the containerised competitors
  will be, so its wall-clock figure includes the same kind of startup cost
  theirs will.
* Its endpoint keys are put through the same resolver as everybody else's,
  rather than trusted because they already happen to be written in the
  manifest's notation. Trusting our own spelling while translating everyone
  else's is the precise asymmetry the harness exists to prevent, and this
  way any resolver bug damages the baseline row first.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from time import perf_counter

from bench.adapters import AdapterContext, AdapterError, AdapterResult
from bench.normalize import (
    EndpointResolver,
    NormalisedFinding,
    ToolRun,
    UnmappedFinding,
    utc_now_iso,
)

#: Exit codes that mean the scan completed. The scanner returns 1 when it
#: found something, which is a normal outcome here rather than a failure.
_SUCCESS_EXIT_CODES = (0, 1)

#: A scan of the local testbed takes seconds. This ceiling turns a hung run
#: into a failed benchmark rather than a stalled one.
_TIMEOUT_SECONDS = 600


def _native_report_path(context: AdapterContext) -> Path:
    """Where the scanner's own report for this repeat is written.

    The 'report-' prefix is load-bearing: the scanner's evaluate command
    derives its evaluation filename by replacing it, and that evaluation is
    what verify_bench_baseline.py cross-checks the harness against.
    """
    directory = Path(context.config.run.output_dir) / "native"
    directory.mkdir(parents=True, exist_ok=True)
    return directory / (
        f"report-{context.tool.name}-{context.target.name}"
        f"-r{context.repeat:02d}.json"
    )


def _count_requests(report: dict) -> int | None:
    """HTTP exchanges made during the scan, counted from its evidence log."""
    evidence = report.get("evidence_log")
    if not evidence:
        return None
    path = Path(evidence)
    if not path.is_file():
        return None
    with path.open(encoding="utf-8") as handle:
        return sum(1 for line in handle if line.strip())


def _normalise_findings(
    report: dict, resolver: EndpointResolver
) -> tuple[tuple[NormalisedFinding, ...], tuple[UnmappedFinding, ...]]:
    findings: list[NormalisedFinding] = []
    unmapped: list[UnmappedFinding] = []

    for item in report.get("findings", []):
        endpoint = item.get("endpoint", {})
        method = endpoint.get("method", "")
        path = endpoint.get("path", "")
        key = resolver.key(method, path) if method and path else None

        if key is None:
            unmapped.append(
                UnmappedFinding(
                    raw_endpoint=path or endpoint.get("key", ""),
                    method=method,
                    native_id=item.get("finding_id", ""),
                    native_name=item.get("title", ""),
                    reason="endpoint not present in the target's OpenAPI document",
                )
            )
            continue

        findings.append(
            NormalisedFinding(
                endpoint_key=key,
                method=method.upper(),
                path_template=key.split(" ", 1)[1],
                raw_endpoint=endpoint.get("key", path),
                vulnerability_class=item.get("vulnerability_class"),
                native_id=item.get("finding_id", ""),
                native_name=item.get("title", ""),
                severity=item.get("severity"),
                confidence=item.get("confidence"),
                # Every finding this scanner raises carries evidence
                # identifiers pointing at the stored request/response pair.
                has_evidence=bool(item.get("evidence_ids")),
            )
        )

    return tuple(findings), tuple(unmapped)


def run(context: AdapterContext) -> AdapterResult:
    """Run one scan and return it normalised, with its coverage block."""
    report_path = _native_report_path(context)
    command = [
        sys.executable,
        "-m",
        "scanner",
        "scan",
        "--config",
        "scanner.toml",
        "--output",
        str(report_path),
    ]

    started_at = utc_now_iso()
    clock = perf_counter()
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=_TIMEOUT_SECONDS
        )
    except subprocess.TimeoutExpired as exc:
        raise AdapterError(
            f"the scanner did not finish within {_TIMEOUT_SECONDS}s"
        ) from exc
    duration = perf_counter() - clock
    finished_at = utc_now_iso()

    if completed.returncode not in _SUCCESS_EXIT_CODES:
        output = (completed.stderr or completed.stdout).strip().splitlines()
        raise AdapterError(
            f"the scanner exited {completed.returncode}: "
            f"{output[-1] if output else 'no output'}"
        )

    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AdapterError(f"could not read {report_path}: {exc}") from exc

    findings, unmapped = _normalise_findings(report, context.resolver)

    record = ToolRun(
        tool=context.tool.name,
        tool_version=report.get("scanner_version", "unknown"),
        tool_kind=context.tool.kind,
        tool_image="",
        target=context.target.name,
        target_base_url=context.target.base_url,
        invocation=" ".join(command),
        started_at=started_at,
        finished_at=finished_at,
        duration_seconds=duration,
        exit_code=completed.returncode,
        requests_issued=_count_requests(report),
        findings=findings,
        unmapped=unmapped,
        notes=(
            f"native report: {report_path}",
            f"evidence log: {report.get('evidence_log', 'none')}",
            "detection policy: "
            + json.dumps(report.get("detection_policy", {}), sort_keys=True),
        ),
        repeat=context.repeat,
    )

    # This scanner declares what it declined to probe, so its true negatives
    # are earned rather than assumed. Competitors will pass None here.
    return AdapterResult(run=record, coverage=report.get("coverage"))