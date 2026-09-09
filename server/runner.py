"""Run a scan and store it, in one operation.

Step 3.3 loads reports that already exist. This module produces them: it
drives Module 2's engines directly, writes the same report and evidence log
the ``scanner scan`` command writes, scores them against the ground-truth
manifest, and then loads all three into the database through the same loader
step 3.3 built.

**Why write files and then load them, rather than inserting from memory.**
It looks like a detour and is deliberate. The report file is the artefact of
record — the thing quoted in the dissertation and traced through in a viva —
and the database row is derived from exactly the bytes on disk, sharing its
fingerprint. That gives one storage path instead of two, so a live scan and
an ingested scan cannot disagree about the same run, and a bug in loading is
found once rather than in two places that drift apart.

**Why a failed scan still gets a row.** A target that is down, or credentials
that stopped working, produce no report at all. Inserting nothing would make
that indistinguishable from never having scanned, and the monitoring in step
3.9 would report silence as health. A failure is recorded as a scan with
status ``failed`` and the reason attached.

Run it as:  python -m server.runner
            python -m server.runner --no-evaluate
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.exc import SQLAlchemyError

from scanner import evaluate as scanner_evaluate
from scanner.auth import AuthManager
from scanner.config import ConfigError, ScannerConfig, load_config
from scanner.corpus import discover_functions, discover_objects
from scanner.discovery import DiscoveryError, fetch_inventory
from scanner.engines import bfla, bola
from scanner.evidence import EvidenceLog
from scanner.http_client import HttpClient
from scanner.report import build_report, write_report

from server.db import session_scope
from server.ingest import IngestError, ingest_report
from server.models import Scan, ScanSource, ScanStatus, Target
from server.settings import get_settings

EXIT_OK = 0
EXIT_FINDINGS_PRESENT = 1
EXIT_CONFIG_ERROR = 2
EXIT_DATABASE_ERROR = 3
EXIT_AUTH_FAILED = 4
EXIT_DISCOVERY_FAILED = 5
EXIT_SCAN_FAILED = 7


class RunError(Exception):
    """Raised when the scan itself could not complete.

    Attributes:
        stage: Which part of the pipeline failed, recorded on the scan row so
            that a reader knows whether the target was unreachable, refused
            the credentials, or served an unusable specification.
        exit_code: Process exit code that matches the scanner's own
            conventions for that failure.
    """

    def __init__(self, message: str, *, stage: str, exit_code: int) -> None:
        super().__init__(message)
        self.stage = stage
        self.exit_code = exit_code


@dataclass(frozen=True)
class RunResult:
    """Outcome of one scan-and-store operation."""

    scan_id: int
    target: str
    status: ScanStatus
    duration_seconds: float
    findings: int = 0
    observations: int = 0
    evidence: int = 0
    report_path: Path | None = None
    evidence_path: Path | None = None
    evaluation_path: Path | None = None
    error: str | None = None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _execute_scan(config: ScannerConfig) -> tuple[Path, Path]:
    """Run both engines and write the report. Returns (report, evidence log).

    This mirrors the ``scan`` subcommand deliberately: one evidence log and
    one authenticated session shared by both engines, so the report and the
    evidence backing it describe the same moment in time. Object discovery
    runs once and feeds both engines.

    Raises:
        RunError: if authentication or specification discovery fails.
    """
    with EvidenceLog.create(config.scan.output_dir, prefix="scan") as evidence:
        with HttpClient(config.scan, evidence) as client:
            auth_result = AuthManager(config, client).login_all()
            if not auth_result.ok:
                reasons = "; ".join(
                    f"{failure.identity.name}: {failure.reason}"
                    for failure in auth_result.failures
                )
                raise RunError(
                    f"authentication failed - {reasons}",
                    stage="authentication",
                    exit_code=EXIT_AUTH_FAILED,
                )

            try:
                inventory = fetch_inventory(config, client)
            except DiscoveryError as exc:
                raise RunError(
                    f"discovery failed - {exc}",
                    stage="discovery",
                    exit_code=EXIT_DISCOVERY_FAILED,
                ) from exc

            objects = discover_objects(config, client, inventory, auth_result.sessions)
            known_id = objects.objects[0].object_id if objects.objects else None
            functions = discover_functions(
                config, client, inventory, auth_result.sessions, known_id
            )

        bola_result = bola.detect(config, inventory, objects)
        bfla_result = bfla.detect(config, inventory, functions)

        document = build_report(config, bola_result, bfla_result, evidence.path)
        report_path = write_report(document, config.scan.output_dir)

    return report_path, evidence.path


def _score_report(config: ScannerConfig, report_path: Path) -> Path | None:
    """Score a report against the ground-truth manifest, if one is available.

    Scoring is not allowed to fail the run. An accuracy figure is a property
    of the measurement setup, not of the target: a missing or unreadable
    manifest means the scan is unscored, and a scan without a score is still
    a scan worth keeping.
    """
    manifest_path = get_settings().ground_truth_file
    if not manifest_path.is_file():
        return None

    try:
        manifest = scanner_evaluate.load_json(manifest_path)
        report = scanner_evaluate.load_json(report_path)
        document = scanner_evaluate.build_evaluation(manifest, report, report_path)
        destination = scanner_evaluate.evaluation_path_for(report_path)
        return scanner_evaluate.write_evaluation(document, destination)
    except (scanner_evaluate.EvaluationError, OSError) as exc:
        print(f"  [WARN] evaluation skipped: {exc}", file=sys.stderr)
        return None


def _record_failure(config: ScannerConfig, started: datetime, error: RunError) -> int:
    """Store a scan row for a run that produced no report. Returns its id.

    The fingerprint column is UNIQUE and a failure has no document to hash, so
    it is derived from the target and the moment the attempt began. Two
    failures are therefore two rows, which is what a monitoring view needs:
    an outage that lasted six cycles should look like six failures, not one.
    """
    finished = _now()
    material = f"failed|{config.target.base_url}|{started.isoformat()}"
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()

    with session_scope() as session:
        target = session.query(Target).filter(
            Target.base_url == config.target.base_url
        ).one_or_none()
        if target is None:
            target = Target(base_url=config.target.base_url)
            session.add(target)
            session.flush()

        scan = Scan(
            target_id=target.id,
            fingerprint=digest,
            status=ScanStatus.FAILED,
            source=ScanSource.LIVE,
            generated_at=finished,
            started_at=started,
            finished_at=finished,
            config_source=str(config.source_path),
            min_confidence=config.detection.min_confidence,
            require_owner_control=config.detection.require_owner_control,
            allow_state_changing=config.corpus.allow_state_changing,
            error=f"{error.stage}: {error}",
        )
        session.add(scan)
        session.flush()
        return scan.id


def run_scan(config_path: str | Path, *, evaluate: bool = True) -> RunResult:
    """Scan the configured target and store the result.

    Args:
        config_path: The scanner TOML configuration to run under.
        evaluate: Whether to score the report against the ground-truth
            manifest and store the scoring alongside it.

    Returns:
        A RunResult describing what was stored, including for a failed run.

    Raises:
        ConfigError: if the configuration cannot be loaded — nothing is
            stored, because without a configuration there is no target to
            attribute a failure to.
        IngestError: if a report was produced but could not be loaded.
    """
    config = load_config(config_path)
    started = _now()

    try:
        report_path, evidence_path = _execute_scan(config)
    except RunError as error:
        scan_id = _record_failure(config, started, error)
        return RunResult(
            scan_id=scan_id,
            target=config.target.base_url,
            status=ScanStatus.FAILED,
            duration_seconds=(_now() - started).total_seconds(),
            error=str(error),
        )

    evaluation_path = _score_report(config, report_path) if evaluate else None
    finished = _now()

    # Load through the step 3.3 path, then mark the row as having been
    # produced here rather than found on disk. The timings are the runner's
    # own: a report records when it was written, not how long the scan took.
    with session_scope() as session:
        stored = ingest_report(session, report_path)
        scan = session.get(Scan, stored.scan_id)
        scan.source = ScanSource.LIVE
        scan.started_at = started
        scan.finished_at = finished

    return RunResult(
        scan_id=stored.scan_id,
        target=stored.target,
        status=ScanStatus.COMPLETED,
        duration_seconds=(finished - started).total_seconds(),
        findings=stored.findings,
        observations=stored.observations,
        evidence=stored.evidence,
        report_path=report_path,
        evidence_path=evidence_path,
        evaluation_path=evaluation_path,
    )


def print_run_result(result: RunResult) -> None:
    """Print what the run produced and where it landed."""
    print("run  scan and store")
    print(f"  Target       : {result.target}")
    print(f"  Status       : {result.status.value}")
    print(f"  Duration     : {result.duration_seconds:.1f}s")
    print(f"  Scan id      : {result.scan_id}")

    if result.status is ScanStatus.FAILED:
        print(f"  Error        : {result.error}")
        print("\n  Recorded as a failed scan so the gap is visible, not silent.")
        return

    print(f"  Findings     : {result.findings}")
    print(f"  Observations : {result.observations}")
    print(f"  Evidence     : {result.evidence}")
    print(f"\n  Report       : {result.report_path}")
    print(f"  Evidence log : {result.evidence_path}")
    if result.evaluation_path is None:
        print("  Evaluation   : not scored")
    else:
        print(f"  Evaluation   : {result.evaluation_path}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="server.runner",
        description="Run a scan against the configured target and store the "
        "report, evidence, and accuracy scoring in the database.",
    )
    parser.add_argument(
        "-c",
        "--config",
        default=None,
        help="Scanner TOML configuration (default: the configured scanner.toml).",
    )
    parser.add_argument(
        "--no-evaluate",
        action="store_true",
        help="Skip scoring the report against the ground-truth manifest.",
    )
    args = parser.parse_args(argv)

    settings = get_settings()
    config_path = args.config or settings.scanner_config_file

    try:
        result = run_scan(config_path, evaluate=not args.no_evaluate)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    except IngestError as exc:
        print(f"Ingest error: {exc}", file=sys.stderr)
        return EXIT_SCAN_FAILED
    except SQLAlchemyError as exc:
        reason = str(exc).strip().splitlines()[0]
        print(f"Database error: {reason}", file=sys.stderr)
        return EXIT_DATABASE_ERROR

    print_run_result(result)

    if result.status is ScanStatus.FAILED:
        return EXIT_SCAN_FAILED
    return EXIT_FINDINGS_PRESENT if result.findings else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())