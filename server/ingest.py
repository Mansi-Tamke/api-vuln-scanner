"""Load Module 2's output files into the platform database.

Module 2 writes three files per run into ``results/``: a report
(``report-<stamp>.json``), the evidence log that backs it
(``scan-<stamp>.jsonl``), and, once ``evaluate`` has run, a scoring
(``evaluation-<stamp>.json``). This module reads that set and turns it into
rows.

Three properties matter more than speed here:

**Idempotence.** Every report is fingerprinted with a SHA-256 of its own
bytes, and the fingerprint column is UNIQUE. Ingesting the same file twice
inserts nothing the second time. Without this a careless ``--all`` would
double every finding count on the dashboard, and the resulting error would
look like a detection problem rather than a loading problem.

**All or nothing.** One report is one transaction. A scan row whose findings
failed halfway would be read by the dashboard as a clean result — a false
negative manufactured by the loader, which is precisely the failure mode this
project exists to measure.

**No re-interpretation.** Severity, confidence, and classification are copied
across as Module 2 decided them. The loader never recomputes a verdict; if it
did, the dashboard and the accuracy figures could disagree about the same
scan.

Run it as:  python -m server.ingest results/report-20260904-140111.json
            python -m server.ingest --all
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from server.db import session_scope
from server.models import (
    Evaluation,
    EvidenceRecord,
    Finding,
    Observation,
    Scan,
    ScanSource,
    ScanStatus,
    Target,
)
from server.settings import get_settings

EXIT_OK = 0
EXIT_INGEST_ERROR = 2
EXIT_DATABASE_ERROR = 3
EXIT_NOTHING_FOUND = 6

#: Report schema versions this loader understands. A report written by a
#: future Module 2 with a different meaning for a field must be refused rather
#: than silently misread — the version is in the document for exactly this.
SUPPORTED_REPORT_SCHEMAS = {"1.0"}


class IngestError(Exception):
    """Raised when a file is missing, unreadable, or not what it claims to be."""


@dataclass(frozen=True)
class IngestResult:
    """What one report contributed to the database."""

    report_path: Path
    scan_id: int
    target: str
    already_present: bool
    findings: int
    observations: int
    evidence: int
    evaluation: bool
    evidence_path: Path | None
    evaluation_path: Path | None
    warnings: tuple[str, ...] = ()


def fingerprint(raw: bytes) -> str:
    """Return the SHA-256 hex digest of a report's bytes.

    Hashing the file rather than a parsed structure means two files that
    differ only in whitespace are two different scans, which is correct: the
    scanner writes each report once and never rewrites it, so a byte
    difference means a different run.
    """
    return hashlib.sha256(raw).hexdigest()


def _filename_of(raw: str) -> str:
    """Return just the filename from a path recorded on another machine.

    A report records its evidence log as an absolute path — on your machine,
    ``D:\\api-vuln-scanner\\results\\scan-20260904-140104.jsonl``. That path is
    meaningless inside a container or on a marker's laptop, and Python's
    ``Path`` will not split a Windows path when running on Linux. The filename
    is the portable part; the directory is taken from wherever the report
    itself was found.
    """
    return raw.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def _parse_timestamp(raw: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp as written by the scanner."""
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw)
    except ValueError as exc:
        raise IngestError(f"unparsable timestamp {raw!r}") from exc


def load_json(path: Path) -> dict[str, Any]:
    """Read and parse a JSON document, naming the file in any failure."""
    if not path.is_file():
        raise IngestError(f"file not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise IngestError(f"{path}: invalid JSON - {exc}") from exc


def evidence_path_for(report_path: Path, document: dict[str, Any]) -> Path | None:
    """Locate the evidence log belonging to a report, if it is still present."""
    recorded = document.get("evidence_log")
    if not recorded:
        return None
    candidate = report_path.parent / _filename_of(str(recorded))
    return candidate if candidate.is_file() else None


def evaluation_path_for(report_path: Path) -> Path | None:
    """Locate the evaluation scored from a report, if one has been written.

    Module 2 names an evaluation after the report it scored, so
    ``report-20260904-140111.json`` pairs with
    ``evaluation-20260904-140111.json`` in the same directory.
    """
    if not report_path.name.startswith("report-"):
        return None
    candidate = report_path.with_name(
        report_path.name.replace("report-", "evaluation-", 1)
    )
    return candidate if candidate.is_file() else None


def _get_or_create_target(session: Session, base_url: str) -> Target:
    """Return the target row for a base URL, creating it on first sight."""
    target = session.scalar(select(Target).where(Target.base_url == base_url))
    if target is None:
        target = Target(base_url=base_url)
        session.add(target)
        session.flush()
    return target


def _as_optional_text(value: Any) -> str | None:
    """Coerce an identifier to text, preserving the difference from absent.

    Object identifiers arrive as numbers in some responses and strings in
    others. They are stored as text so that ``101`` and ``"101"`` are the same
    object, while a genuinely missing owner stays NULL rather than becoming
    the string ``"None"``.
    """
    return None if value is None else str(value)


def _add_findings(session: Session, scan: Scan, document: dict[str, Any]) -> int:
    """Insert every finding and its observations. Returns the observation count."""
    observation_count = 0

    for entry in document.get("findings", []):
        endpoint = entry.get("endpoint", {})
        finding = Finding(
            scan_id=scan.id,
            finding_ref=entry["finding_id"],
            endpoint_key=endpoint.get("key", ""),
            method=endpoint.get("method", ""),
            path=endpoint.get("path", ""),
            vulnerability_class=entry["vulnerability_class"],
            class_name=entry.get("class_name", ""),
            owasp_api_id=entry.get("owasp_api_id", ""),
            cwe=entry.get("cwe", ""),
            severity=entry["severity"],
            confidence=entry["confidence"],
            title=entry.get("title", ""),
            detection_rule=entry.get("detection_rule", ""),
            rationale=entry.get("rationale", ""),
            occurrences=entry.get("occurrences", 0),
        )
        session.add(finding)
        session.flush()

        for index, item in enumerate(entry.get("observations", [])):
            session.add(
                Observation(
                    finding_id=finding.id,
                    sequence=index,
                    actor=item.get("actor", ""),
                    actor_role=item.get("actor_role", ""),
                    actor_user_id=str(item.get("actor_user_id", "")),
                    method=item.get("method", ""),
                    url=item.get("url", ""),
                    status_code=item.get("status_code"),
                    object_id=_as_optional_text(item.get("object_id")),
                    object_owner_id=_as_optional_text(item.get("object_owner_id")),
                    control_actor=item.get("control_actor"),
                    control_status=item.get("control_status"),
                    evidence_ref=item.get("evidence_id", ""),
                    note=item.get("note", ""),
                )
            )
            observation_count += 1

    return observation_count


def _add_evidence(session: Session, scan: Scan, path: Path) -> tuple[int, list[str]]:
    """Insert every exchange from a JSON Lines evidence log.

    A malformed line is reported and skipped rather than aborting the report:
    losing one exchange costs a traceable link, while losing the whole scan
    costs the finding that link supported.
    """
    inserted = 0
    warnings: list[str] = []
    seen: set[str] = set()

    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                warnings.append(f"{path.name} line {number}: invalid JSON ({exc.msg})")
                continue

            reference = entry.get("evidence_id")
            if not reference:
                warnings.append(f"{path.name} line {number}: no evidence_id, skipped")
                continue
            if reference in seen:
                warnings.append(f"{path.name} line {number}: duplicate {reference}")
                continue
            seen.add(reference)

            request = entry.get("request") or {}
            response = entry.get("response") or {}

            session.add(
                EvidenceRecord(
                    scan_id=scan.id,
                    evidence_ref=reference,
                    logged_at=_parse_timestamp(entry.get("logged_at")),
                    label=entry.get("label"),
                    identity=entry.get("identity"),
                    request_method=request.get("method", ""),
                    request_url=request.get("url", ""),
                    request_headers=request.get("headers"),
                    request_body=request.get("body"),
                    response_status=response.get("status_code"),
                    response_headers=response.get("headers"),
                    response_body=response.get("body"),
                    response_body_length=response.get("body_length"),
                    elapsed_ms=entry.get("elapsed_ms"),
                    attempts=entry.get("attempts"),
                    error=entry.get("error"),
                )
            )
            inserted += 1

    return inserted, warnings


def _add_evaluation(session: Session, scan: Scan, path: Path) -> bool:
    """Insert the accuracy scoring for a scan, if it has not been stored."""
    document = load_json(path)
    manifest_version = str(document.get("manifest_version", "unknown"))

    existing = session.scalar(
        select(Evaluation).where(
            Evaluation.scan_id == scan.id,
            Evaluation.manifest_version == manifest_version,
        )
    )
    if existing is not None:
        return False

    as_run = document.get("as_run", {})
    detection_only = document.get("detection_only", {})

    session.add(
        Evaluation(
            scan_id=scan.id,
            evaluation_schema_version=document.get("evaluation_schema_version"),
            manifest_version=manifest_version,
            as_run_true_positives=as_run.get("true_positives", 0),
            as_run_false_positives=as_run.get("false_positives", 0),
            as_run_true_negatives=as_run.get("true_negatives", 0),
            as_run_false_negatives=as_run.get("false_negatives", 0),
            as_run_precision=as_run.get("precision"),
            as_run_recall=as_run.get("recall"),
            as_run_f1=as_run.get("f1"),
            detection_only_true_positives=detection_only.get("true_positives", 0),
            detection_only_false_positives=detection_only.get("false_positives", 0),
            detection_only_true_negatives=detection_only.get("true_negatives", 0),
            detection_only_false_negatives=detection_only.get("false_negatives", 0),
            detection_only_precision=detection_only.get("precision"),
            detection_only_recall=detection_only.get("recall"),
            detection_only_f1=detection_only.get("f1"),
            endpoints=document.get("endpoints"),
        )
    )
    return True


def ingest_report(session: Session, report_path: Path) -> IngestResult:
    """Load one report, with its evidence log and evaluation if present.

    Raises:
        IngestError: if the file is missing, unparsable, or written to a
            report schema this loader does not understand.
    """
    report_path = report_path.resolve()
    if not report_path.is_file():
        raise IngestError(f"report not found: {report_path}")

    raw = report_path.read_bytes()
    try:
        document = json.loads(raw.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise IngestError(f"{report_path}: invalid JSON - {exc}") from exc

    schema = document.get("report_schema_version")
    if schema not in SUPPORTED_REPORT_SCHEMAS:
        raise IngestError(
            f"{report_path}: report_schema_version {schema!r} is not supported "
            f"(this loader reads {sorted(SUPPORTED_REPORT_SCHEMAS)})"
        )

    digest = fingerprint(raw)
    evidence_file = evidence_path_for(report_path, document)
    evaluation_file = evaluation_path_for(report_path)

    existing = session.scalar(select(Scan).where(Scan.fingerprint == digest))
    if existing is not None:
        # The report is already stored. An evaluation written after the report
        # was first ingested is still worth adding, so that scoring a report
        # later does not require re-ingesting it.
        added_evaluation = (
            _add_evaluation(session, existing, evaluation_file)
            if evaluation_file
            else False
        )
        return IngestResult(
            report_path=report_path,
            scan_id=existing.id,
            target=existing.target.base_url,
            already_present=True,
            findings=len(existing.findings),
            observations=sum(len(item.observations) for item in existing.findings),
            evidence=len(existing.evidence),
            evaluation=added_evaluation,
            evidence_path=evidence_file,
            evaluation_path=evaluation_file,
        )

    summary = document.get("summary", {})
    policy = document.get("detection_policy", {})
    target = _get_or_create_target(session, document["target"])

    generated_at = _parse_timestamp(document.get("generated_at"))
    if generated_at is None:
        raise IngestError(f"{report_path}: report has no generated_at timestamp")

    scan = Scan(
        target_id=target.id,
        fingerprint=digest,
        status=ScanStatus.COMPLETED,
        source=ScanSource.INGESTED,
        generated_at=generated_at,
        scanner_version=document.get("scanner_version"),
        report_schema_version=schema,
        config_source=document.get("config_source"),
        min_confidence=policy.get("min_confidence"),
        require_owner_control=policy.get("require_owner_control"),
        allow_state_changing=policy.get("allow_state_changing"),
        total_findings=summary.get("total_findings", 0),
        affected_endpoints=summary.get("affected_endpoints", 0),
        total_observations=summary.get("total_observations", 0),
        report_path=str(report_path),
        evidence_log_path=str(evidence_file) if evidence_file else None,
        coverage=document.get("coverage"),
        report_json=document,
    )
    session.add(scan)
    session.flush()

    target.last_seen_at = generated_at

    observations = _add_findings(session, scan, document)

    warnings: list[str] = []
    evidence_count = 0
    if evidence_file is not None:
        evidence_count, warnings = _add_evidence(session, scan, evidence_file)
    elif document.get("evidence_log"):
        warnings.append(
            "evidence log named in the report was not found beside it; "
            "observations will resolve to 'evidence not loaded'"
        )

    evaluation_added = (
        _add_evaluation(session, scan, evaluation_file) if evaluation_file else False
    )

    return IngestResult(
        report_path=report_path,
        scan_id=scan.id,
        target=target.base_url,
        already_present=False,
        findings=len(document.get("findings", [])),
        observations=observations,
        evidence=evidence_count,
        evaluation=evaluation_added,
        evidence_path=evidence_file,
        evaluation_path=evaluation_file,
        warnings=tuple(warnings),
    )


def find_reports(results_dir: Path) -> list[Path]:
    """Return every report in a directory, oldest first.

    Chronological order matters: step 3.8 compares each scan with the one
    before it, and inserting them out of order would describe a flaw that was
    fixed as one that had just appeared.
    """
    return sorted(Path(results_dir).glob("report-*.json"))


def print_result(result: IngestResult) -> None:
    """Print what one report contributed."""
    state = "already stored" if result.already_present else "ingested"
    print(f"\n  {result.report_path.name}  [{state}]")
    print(f"    Scan id      : {result.scan_id}")
    print(f"    Target       : {result.target}")
    print(f"    Findings     : {result.findings}")
    print(f"    Observations : {result.observations}")

    if result.evidence_path is None:
        print("    Evidence     : log not found (findings still traceable by id)")
    else:
        print(f"    Evidence     : {result.evidence} from {result.evidence_path.name}")

    if result.evaluation_path is None:
        print("    Evaluation   : none written for this report")
    elif result.evaluation:
        print(f"    Evaluation   : loaded from {result.evaluation_path.name}")
    else:
        print("    Evaluation   : already stored")

    for warning in result.warnings:
        print(f"    [WARN] {warning}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="server.ingest",
        description="Load scanner reports, evidence logs, and evaluations "
        "into the platform database.",
    )
    parser.add_argument(
        "report",
        nargs="?",
        help="Report file to load. Omit and pass --all to load a whole directory.",
    )
    parser.add_argument(
        "-a",
        "--all",
        action="store_true",
        help="Load every report-*.json in the results directory, oldest first.",
    )
    parser.add_argument(
        "-d",
        "--results-dir",
        default=None,
        help="Directory to scan with --all (default: the configured results dir).",
    )
    args = parser.parse_args(argv)

    if not args.report and not args.all:
        parser.error("give a report path, or --all")

    settings = get_settings()
    if args.all:
        directory = (
            Path(args.results_dir) if args.results_dir else settings.results_directory
        )
        reports = find_reports(directory)
        if not reports:
            print(f"No report-*.json found in {directory}", file=sys.stderr)
            return EXIT_NOTHING_FOUND
        print(f"ingest  {len(reports)} report(s) from {directory}")
    else:
        reports = [Path(args.report)]
        print("ingest  1 report")

    ingested = 0
    skipped = 0
    try:
        for report in reports:
            # One transaction per report: a file that fails to load leaves the
            # reports before it stored and the database consistent.
            with session_scope() as session:
                result = ingest_report(session, report)
            print_result(result)
            if result.already_present:
                skipped += 1
            else:
                ingested += 1
    except IngestError as exc:
        print(f"\nIngest error: {exc}", file=sys.stderr)
        return EXIT_INGEST_ERROR
    except SQLAlchemyError as exc:
        # A stopped container is the most common cause and is not a bug in the
        # data. Printing the first line of the driver's message keeps that
        # distinguishable from a malformed report, which a stack trace does not.
        reason = str(exc).strip().splitlines()[0]
        print(f"\nDatabase error: {reason}", file=sys.stderr)
        return EXIT_DATABASE_ERROR

    print(f"\n  Ingested : {ingested}")
    print(f"  Skipped  : {skipped} (already stored)")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())