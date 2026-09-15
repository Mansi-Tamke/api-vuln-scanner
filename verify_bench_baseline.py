"""Prove the benchmark harness agrees with the scanner's own evaluation.

Module 2 measured this scanner against the testbed using the scanner's own
evaluate command. Module 4 measures it again, through the benchmark harness,
by a different code path. Those two numbers must be identical. If they are
not, the harness is miscounting, and every competitor row it produces later
would be wrong in a way that looks entirely plausible -- which is the worst
kind of wrong a benchmark can be.

This is the instrument calibration step, and it runs against a known answer
before any unknown one is measured. Companion to verify_testbed.py, which
does the same job one layer down.

Usage:  python verify_bench_baseline.py
Exits non-zero on any disagreement.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

NATIVE_DIR = Path("bench_results") / "native"
SCORES_DIR = Path("bench_results") / "scores"

#: The figures that must match. Counts and rates both: matching rates with
#: mismatched counts would mean two different errors cancelling out.
COMPARED_FIELDS = (
    "true_positives",
    "false_positives",
    "true_negatives",
    "false_negatives",
    "precision",
    "recall",
    "f1",
)


def newest_native_report() -> Path:
    reports = sorted(NATIVE_DIR.glob("report-scanner-*.json"))
    if not reports:
        raise SystemExit(
            f"no scanner report in {NATIVE_DIR}; "
            f"run 'python -m bench run --tool scanner --repeats 1' first"
        )
    return reports[-1]


def evaluate_natively(report: Path) -> dict:
    """Score the same report with the scanner's own evaluate command."""
    completed = subprocess.run(
        [sys.executable, "-m", "scanner", "evaluate", "--report", str(report)],
        capture_output=True,
        text=True,
    )
    if completed.returncode not in (0, 1):
        raise SystemExit(
            f"scanner evaluate exited {completed.returncode}:\n"
            f"{completed.stderr.strip()}"
        )
    evaluation = report.with_name(report.name.replace("report-", "evaluation-", 1))
    if not evaluation.is_file():
        raise SystemExit(f"expected an evaluation at {evaluation}, found none")
    return json.loads(evaluation.read_text(encoding="utf-8"))


def harness_score(report: Path) -> dict:
    """The harness's own score document for the same run."""
    match = re.match(r"report-(?P<tool>.+?)-(?P<target>.+?)-r(?P<n>\d+)\.json$", report.name)
    if not match:
        raise SystemExit(f"unexpected report filename: {report.name}")
    score_file = SCORES_DIR / (
        f"score-{match['target']}-{match['tool']}-r{match['n']}.json"
    )
    if not score_file.is_file():
        raise SystemExit(f"no harness score at {score_file}")
    return json.loads(score_file.read_text(encoding="utf-8"))


def compare(section: str, native: dict, harness: dict) -> bool:
    print(f"\n{section}")
    print(f"  {'field':<20}{'scanner evaluate':>18}{'bench harness':>16}   verdict")
    agreed = True
    for field in COMPARED_FIELDS:
        left, right = native.get(field), harness.get(field)
        ok = left == right
        agreed = agreed and ok
        print(
            f"  {field:<20}{str(left):>18}{str(right):>16}   "
            f"{'ok' if ok else 'MISMATCH'}"
        )
    return agreed


def main() -> int:
    report = newest_native_report()
    print(f"Calibrating the benchmark harness against {report}")

    native = evaluate_natively(report)
    harness = harness_score(report)

    agreed = compare("as-run", native["as_run"], harness["as_run"])
    agreed &= compare(
        "detection-only", native["detection_only"], harness["detection_only"]
    )

    print()
    if not agreed:
        print(
            "CALIBRATION FAILED. The harness disagrees with the scanner's own "
            "evaluation, so no competitor row it produces can be trusted."
        )
        return 1
    print(
        "Calibration passed: the benchmark harness reproduces the scanner's "
        "own evaluation exactly."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())