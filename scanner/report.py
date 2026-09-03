"""Assembly and persistence of the machine-readable scan report.

Until now every engine result has been printed to the terminal and then
lost. A printed table is fine for a person reading a single run, but it
cannot be compared against the ground-truth manifest, diffed against an
earlier run, or handed to a dashboard. This module turns the two engine
results into one JSON document with a stable schema, written beside the
evidence log that supports it.

Two decisions here matter for the accuracy measurement that follows:

* Findings from both engines pass through a single FindingSet, so an
  endpoint carrying both an object-level and a function-level defect is
  reported once per class rather than once per probe.
* Everything the scanner examined and did not report is recorded in a
  coverage block. An endpoint that was tested and refused every
  unprivileged caller is a true negative; an endpoint that was never
  reached is merely unknown. Collapsing the two would inflate the accuracy
  figures without anyone noticing.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scanner import __version__
from scanner.config import ScannerConfig
from scanner.engines.bfla import BflaResult
from scanner.engines.bola import BolaResult, SuppressedFinding
from scanner.findings import FindingSet

#: Version of the report document produced by this module. Raise it whenever a
#: field changes meaning, so a consumer can refuse a report it cannot read.
REPORT_SCHEMA_VERSION = "1.0"

#: Filename stem for written reports, matching the evidence-log convention.
REPORT_PREFIX = "report"


def _timestamp() -> str:
    """UTC timestamp used in report filenames, matching the evidence log."""
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")


def _suppressed_to_dict(item: SuppressedFinding) -> dict[str, Any]:
    """Render one candidate that fell below the reporting threshold."""
    return {
        "endpoint_key": item.endpoint_key,
        "object_id": item.object_id,
        "actor": item.actor,
        "confidence": item.confidence.value,
        "reason": item.reason,
    }


def _bola_coverage(result: BolaResult) -> dict[str, Any]:
    """What the object-level engine examined, including what it withheld."""
    return {
        "candidates_considered": result.considered,
        "skipped_self_access": result.skipped_self_access,
        "reported": len(result.findings),
        "suppressed": [_suppressed_to_dict(item) for item in result.suppressed],
    }


def _bfla_coverage(result: BflaResult) -> dict[str, Any]:
    """What the function-level engine examined, including verified controls.

    A verified control is an endpoint that refused every unprivileged caller.
    It is recorded by name because it is the only positive evidence that a
    correct implementation was tested rather than missed.
    """
    return {
        "candidates_considered": result.considered,
        "skipped_privileged_callers": result.skipped_privileged_callers,
        "reported": len(result.findings),
        "suppressed": [_suppressed_to_dict(item) for item in result.suppressed],
        "verified_controls": [
            {
                "endpoint_key": control.endpoint_key,
                "refused_actors": list(control.refused_actors),
                "refusal_statuses": list(control.refusal_statuses),
                "evidence_ids": list(control.evidence_ids),
            }
            for control in result.verified_controls
        ],
        "untested": [
            {"endpoint_key": endpoint_key, "reason": reason}
            for endpoint_key, reason in result.untested
        ],
    }


def build_report(
    config: ScannerConfig,
    bola_result: BolaResult,
    bfla_result: BflaResult,
    evidence_path: Path | None = None,
) -> dict[str, Any]:
    """Combine both engine results into one report document.

    Args:
        config: The configuration the scan ran under, recorded so that a
            report can be interpreted without the operator remembering which
            thresholds were in force.
        bola_result: Output of the object-level engine.
        bfla_result: Output of the function-level engine.
        evidence_path: Location of the evidence log backing this scan.

    Returns:
        A JSON-serialisable dictionary.
    """
    findings = FindingSet()
    findings.extend(bola_result.findings)
    findings.extend(bfla_result.findings)

    document = findings.to_dict(
        target=config.target.base_url,
        evidence_log=str(evidence_path) if evidence_path is not None else None,
    )

    document["report_schema_version"] = REPORT_SCHEMA_VERSION
    document["scanner_version"] = __version__
    document["config_source"] = str(config.source_path)
    document["detection_policy"] = {
        "min_confidence": config.detection.min_confidence,
        "require_owner_control": config.detection.require_owner_control,
        "allow_state_changing": config.corpus.allow_state_changing,
    }
    document["coverage"] = {
        "bola": _bola_coverage(bola_result),
        "bfla": _bfla_coverage(bfla_result),
    }
    return document


def report_path(output_dir: Path, timestamp: str | None = None) -> Path:
    """Build the path the next report will be written to."""
    stamp = timestamp or _timestamp()
    return Path(output_dir) / f"{REPORT_PREFIX}-{stamp}.json"


def write_report(
    document: dict[str, Any],
    output_dir: Path,
    path: Path | None = None,
) -> Path:
    """Write the report as indented JSON and return where it landed.

    Indented rather than compact: this file is read by people during a viva
    as often as by code, and a diff between two runs should be legible.
    """
    destination = Path(path) if path is not None else report_path(Path(output_dir))
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(document, indent=2) + "\n",
        encoding="utf-8",
    )
    return destination