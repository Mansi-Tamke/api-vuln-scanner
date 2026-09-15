"""Scoring a normalised run against a target's ground truth.

The fairness of this whole module rests on a single decision made here: the
benchmark does not reimplement scoring. It imports scanner.evaluate and uses
the same score_endpoints and tally functions that produced the Module 2
figures. Two implementations of "the same rule" drift, and the drift is
invisible because both look correct -- and it would drift in favour of
whichever tool the newer code was written against. There is therefore one
definition of a true positive in this project, and the project's own scanner
gets no home-ground advantage from it.

Three further decisions are recorded here because each could otherwise
distort a result quietly:

* Only findings that CLAIM an authorization class are graded. ZAP reporting
  a missing security header on a /secure/ endpoint is not a false positive:
  it never claimed an authorization flaw there, and penalising it would rig
  the precision column in this project's favour. Such findings are counted
  separately, in a column where the general-purpose scanners legitimately
  do better than this one.

* Competitors report no coverage block, so their coverage is assumed
  complete. That gifts them true negatives on secure endpoints they may
  never have probed -- generous to them, conservative against this project,
  which is the safe direction for a benchmark written by an entrant. The
  assumption is stamped on every score document rather than left implicit.

* An authorization finding raised against an out-of-scope or off-spec
  endpoint is not scored, because the manifest grades only labelled
  endpoints. Rather than change that rule and invalidate the published
  Module 2 figures, such findings are disclosed in their own bucket and
  carried into the threats-to-validity discussion.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from bench.normalize import NormalisedFinding, ToolRun
from scanner.evaluate import EndpointScore, score_endpoints, tally

#: Version of the score document produced by this module.
SCORE_SCHEMA_VERSION = "1.0"

#: The vulnerability classes this benchmark grades. A finding outside these
#: classes is a real finding about something else, not a false positive.
AUTHORIZATION_CLASSES = ("BOLA", "BFLA")


class ScoringError(Exception):
    """Raised when a run cannot be scored against a manifest."""


def load_manifest(path: str | Path) -> dict[str, Any]:
    """Read a ground-truth manifest, failing with a message naming the file."""
    source = Path(path)
    try:
        return json.loads(source.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ScoringError(f"ground truth not found: {source}") from exc
    except json.JSONDecodeError as exc:
        raise ScoringError(f"{source}: not valid JSON ({exc})") from exc


def endpoint_labels(manifest: dict[str, Any]) -> dict[str, str]:
    """'{METHOD} {template}' -> the manifest's label for that endpoint."""
    labels: dict[str, str] = {}
    for endpoint in manifest.get("endpoints", []):
        method, path = endpoint.get("method"), endpoint.get("path")
        if method and path:
            labels[f"{method.upper()} {path}"] = endpoint.get("label", "")
    return labels


def is_authorization_finding(finding: NormalisedFinding) -> bool:
    """Does this finding claim a broken-authorization flaw?"""
    return (finding.vulnerability_class or "").upper() in AUTHORIZATION_CLASSES


def partition_findings(
    run: ToolRun, manifest: dict[str, Any]
) -> tuple[
    list[NormalisedFinding], list[NormalisedFinding], list[NormalisedFinding]
]:
    """Split a run's findings into graded, other-class, and off-map.

    graded      authorization findings on an endpoint the manifest grades
    other       findings claiming some other class entirely
    off_map     authorization findings on out-of-scope or unknown endpoints
    """
    labels = endpoint_labels(manifest)
    graded: list[NormalisedFinding] = []
    other: list[NormalisedFinding] = []
    off_map: list[NormalisedFinding] = []

    for finding in run.findings:
        if not is_authorization_finding(finding):
            other.append(finding)
        elif labels.get(finding.endpoint_key) in ("vulnerable", "secure"):
            graded.append(finding)
        else:
            off_map.append(finding)
    return graded, other, off_map


def as_report(
    findings: list[NormalisedFinding],
    run: ToolRun,
    coverage: dict[str, Any] | None,
) -> dict[str, Any]:
    """Project findings into the report shape scanner.evaluate consumes.

    An empty coverage block means 'nothing was declared untested', which
    scanner.evaluate reads as every endpoint having been probed.
    """
    return {
        "target": run.target_base_url,
        "detection_policy": {"tool": run.tool, "invocation": run.invocation},
        "findings": [
            {
                "endpoint": {"key": finding.endpoint_key},
                "vulnerability_class": finding.vulnerability_class,
            }
            for finding in findings
        ],
        "coverage": coverage or {},
    }


def _derived(counts: dict[str, Any]) -> dict[str, Any]:
    """Accuracy and false-positive rate, left undefined rather than zeroed.

    A false-positive rate of 0.0 means the tool raised no false alarms among
    real negatives. An undefined rate means there were no negatives to raise
    one against. Reporting the second as the first would be a different and
    false claim.
    """
    true_positives = counts["true_positives"]
    false_positives = counts["false_positives"]
    true_negatives = counts["true_negatives"]
    false_negatives = counts["false_negatives"]

    total = true_positives + false_positives + true_negatives + false_negatives
    negatives = false_positives + true_negatives

    accuracy = (
        (true_positives + true_negatives) / total if total else None
    )
    false_positive_rate = false_positives / negatives if negatives else None

    return {
        "accuracy": None if accuracy is None else round(accuracy, 4),
        "false_positive_rate": (
            None if false_positive_rate is None else round(false_positive_rate, 4)
        ),
    }


def _with_rates(counts: dict[str, Any]) -> dict[str, Any]:
    return {**counts, **_derived(counts)}


def _per_class(
    scores: tuple[EndpointScore, ...], *, tested_only: bool
) -> dict[str, Any]:
    """The same counts, computed separately for each authorization class.

    A tool that detects BOLA well and BFLA not at all reports the same
    aggregate F1 as one that is mediocre at both. The per-class split is
    what makes those two tools distinguishable in the results chapter.
    """
    breakdown: dict[str, Any] = {}
    for name in AUTHORIZATION_CLASSES:
        subset = tuple(
            item
            for item in scores
            if (item.vulnerability_class or "").upper() == name
        )
        if subset:
            breakdown[name] = _with_rates(
                tally(subset, tested_only=tested_only).to_dict()
            )
    return breakdown


def build_score(
    run: ToolRun,
    manifest: dict[str, Any],
    *,
    coverage: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Score one run and render the result as a JSON-serialisable document."""
    graded, other, off_map = partition_findings(run, manifest)
    report = as_report(graded, run, coverage)

    scores = score_endpoints(manifest, report)
    if not scores:
        raise ScoringError(
            "the manifest labels no endpoints 'vulnerable' or 'secure'"
        )

    as_run = _with_rates(tally(scores, tested_only=False).to_dict())
    detection_only = _with_rates(tally(scores, tested_only=True).to_dict())

    true_positives = as_run["true_positives"]
    requests = run.requests_issued
    requests_per_true_positive = (
        round(requests / true_positives, 1)
        if requests is not None and true_positives
        else None
    )

    return {
        "score_schema_version": SCORE_SCHEMA_VERSION,
        "tool": run.tool,
        "tool_version": run.tool_version,
        "target": run.target,
        "repeat": run.repeat,
        "manifest_version": manifest.get("manifest_version"),
        # Stamped, not implied: a reader must be able to see whether the
        # true negatives below were earned or assumed.
        "coverage_source": "reported" if coverage else "assumed-complete",
        "as_run": as_run,
        "detection_only": detection_only,
        "by_class": {
            "as_run": _per_class(scores, tested_only=False),
            "detection_only": _per_class(scores, tested_only=True),
        },
        "findings_considered": {
            "graded_authorization": len(graded),
            "other_class": len(other),
            "authorization_off_map": len(off_map),
            "unmapped_endpoint": len(run.unmapped),
            "total_reported": len(run.findings) + len(run.unmapped),
        },
        "efficiency": {
            "duration_seconds": round(run.duration_seconds, 3),
            "requests_issued": requests,
            "requests_per_true_positive": requests_per_true_positive,
        },
        "endpoints": [item.to_dict() for item in scores],
        "disclosures": {
            "other_class_findings": [item.to_dict() for item in other],
            "unscored_authorization_findings": [item.to_dict() for item in off_map],
            "unmapped_findings": [item.to_dict() for item in run.unmapped],
        },
    }


def save_score(document: dict[str, Any], output_dir: str | Path) -> Path:
    """Write a score document beside the runs it was computed from."""
    directory = Path(output_dir) / "scores"
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / (
        f"score-{document['target']}-{document['tool']}"
        f"-r{document['repeat']:02d}.json"
    )
    destination.write_text(
        json.dumps(document, indent=2) + "\n", encoding="utf-8"
    )
    return destination