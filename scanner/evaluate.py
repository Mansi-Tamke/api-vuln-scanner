"""Accuracy measurement of a scan report against the ground-truth manifest.

A scanner that reports nothing is silent, not correct, and a scanner that
reports everything is loud, not thorough. The only way to tell them apart is
to score real output against a labelled answer key, which is what the
testbed's ground_truth.json exists to provide.

The scoring rule is the one the manifest itself states: a finding on an
endpoint labelled vulnerable is a true positive, a finding on one labelled
secure is a false positive, and so on. One subtlety is added here, and it is
the reason the report carries a coverage block at all. An endpoint the
scanner never probed also produces "no finding" -- outwardly identical to an
endpoint that was probed and cleared. Counting the first as a true negative
would credit the scanner for work it declined to do. So every endpoint is
classified as tested or untested first, and untested ones are handled apart:

* An untested *vulnerable* endpoint is a false negative, but one caused by
  policy rather than by a failure of the detection logic.
* An untested *secure* endpoint is not scored at all. There is no evidence
  either way, and inventing a true negative would inflate the result.

Both figures are therefore produced: the as-run accuracy, which is what this
scan actually achieved, and the detection-only accuracy, which is what the
logic achieves on the endpoints it was permitted to reach. Quoting only the
second overstates the tool; quoting only the first blames the detector for a
safety setting.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: Version of the evaluation document produced by this module.
EVALUATION_SCHEMA_VERSION = "1.0"

#: Manifest labels that are graded. Anything else is out of scope by design.
GRADED_LABELS = ("vulnerable", "secure")


class EvaluationError(Exception):
    """Raised when the manifest or the report cannot be scored."""


@dataclass(frozen=True)
class EndpointScore:
    """How one labelled endpoint was scored, and why."""

    endpoint_key: str
    label: str
    vulnerability_class: str | None
    reported: bool
    tested: bool
    outcome: str
    note: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint_key": self.endpoint_key,
            "label": self.label,
            "vulnerability_class": self.vulnerability_class,
            "reported": self.reported,
            "tested": self.tested,
            "outcome": self.outcome,
            "note": self.note,
        }


@dataclass(frozen=True)
class Scores:
    """Confusion-matrix counts and the rates derived from them.

    Rates are None rather than zero when undefined. A precision of zero means
    every finding was wrong; an undefined precision means there were no
    findings to be right or wrong about, and reporting that as 0.0 would be a
    different and false claim.
    """

    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int

    @property
    def precision(self) -> float | None:
        denominator = self.true_positives + self.false_positives
        return self.true_positives / denominator if denominator else None

    @property
    def recall(self) -> float | None:
        denominator = self.true_positives + self.false_negatives
        return self.true_positives / denominator if denominator else None

    @property
    def f1(self) -> float | None:
        precision, recall = self.precision, self.recall
        if precision is None or recall is None or precision + recall == 0:
            return None
        return 2 * precision * recall / (precision + recall)

    def to_dict(self) -> dict[str, Any]:
        def rounded(value: float | None) -> float | None:
            return None if value is None else round(value, 4)

        return {
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "true_negatives": self.true_negatives,
            "false_negatives": self.false_negatives,
            "precision": rounded(self.precision),
            "recall": rounded(self.recall),
            "f1": rounded(self.f1),
        }


def load_json(path: Path) -> dict[str, Any]:
    """Read a JSON document, failing with a message that names the file."""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise EvaluationError(f"file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise EvaluationError(f"{path}: not valid JSON ({exc})") from exc


def latest_report(output_dir: Path) -> Path:
    """The most recent report in the output directory.

    Report filenames carry a sortable UTC timestamp, so lexical order is
    chronological order and no file metadata needs to be trusted.
    """
    candidates = sorted(Path(output_dir).glob("report-*.json"))
    if not candidates:
        raise EvaluationError(
            f"no report-*.json in {output_dir}; run 'scanner scan' first"
        )
    return candidates[-1]


def reported_endpoints(report: dict[str, Any]) -> set[str]:
    """Endpoint keys carrying at least one finding."""
    return {finding["endpoint"]["key"] for finding in report.get("findings", [])}


def untested_endpoints(report: dict[str, Any]) -> dict[str, str]:
    """Endpoint keys the scanner never probed, mapped to the stated reason."""
    untested: dict[str, str] = {}
    for section in report.get("coverage", {}).values():
        for entry in section.get("untested", []):
            untested[entry["endpoint_key"]] = entry.get("reason", "not tested")
    return untested


def score_endpoints(
    manifest: dict[str, Any], report: dict[str, Any]
) -> tuple[EndpointScore, ...]:
    """Score every graded endpoint in the manifest against the report."""
    reported = reported_endpoints(report)
    untested = untested_endpoints(report)

    scores: list[EndpointScore] = []
    for endpoint in manifest.get("endpoints", []):
        label = endpoint.get("label")
        if label not in GRADED_LABELS:
            continue

        key = f"{endpoint['method'].upper()} {endpoint['path']}"
        is_reported = key in reported
        reason = untested.get(key)
        tested = reason is None

        if label == "vulnerable":
            if is_reported:
                outcome, note = "TP", "flaw correctly reported"
            elif tested:
                outcome, note = "FN", "probed, but no finding was raised"
            else:
                outcome, note = "FN", f"never probed: {reason}"
        else:
            if is_reported:
                outcome, note = "FP", "finding raised against a correct control"
            elif tested:
                outcome, note = "TN", "probed and correctly cleared"
            else:
                outcome, note = "UNSCORED", f"never probed: {reason}"

        scores.append(
            EndpointScore(
                endpoint_key=key,
                label=label,
                vulnerability_class=endpoint.get("vulnerability_class"),
                reported=is_reported,
                tested=tested,
                outcome=outcome,
                note=note,
            )
        )
    return tuple(scores)


def tally(scores: tuple[EndpointScore, ...], *, tested_only: bool) -> Scores:
    """Count outcomes, optionally restricted to endpoints actually probed."""
    selected = [item for item in scores if item.tested] if tested_only else list(scores)
    counts = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
    for item in selected:
        if item.outcome in counts:
            counts[item.outcome] += 1
    return Scores(
        true_positives=counts["TP"],
        false_positives=counts["FP"],
        true_negatives=counts["TN"],
        false_negatives=counts["FN"],
    )


def build_evaluation(
    manifest: dict[str, Any],
    report: dict[str, Any],
    report_file: Path,
) -> dict[str, Any]:
    """Score a report and render the result as a JSON-serialisable document."""
    scores = score_endpoints(manifest, report)
    if not scores:
        raise EvaluationError(
            "the manifest contains no endpoints labelled 'vulnerable' or 'secure'"
        )

    return {
        "evaluation_schema_version": EVALUATION_SCHEMA_VERSION,
        "report": str(report_file),
        "manifest_version": manifest.get("manifest_version"),
        "target": report.get("target"),
        "detection_policy": report.get("detection_policy"),
        "as_run": tally(scores, tested_only=False).to_dict(),
        "detection_only": tally(scores, tested_only=True).to_dict(),
        "endpoints": [item.to_dict() for item in scores],
    }


def evaluation_path_for(report_file: Path) -> Path:
    """Where the evaluation of a given report belongs, beside the report."""
    report_file = Path(report_file)
    return report_file.with_name(
        report_file.name.replace("report-", "evaluation-", 1)
    )


def write_evaluation(document: dict[str, Any], path: Path) -> Path:
    """Write the evaluation as indented JSON and return where it landed."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return destination
