"""Read endpoints: scans, findings, observations, and evidence.

The route set follows the shape of the data rather than the shape of any one
screen. A dashboard page that needs three things makes three requests; an
endpoint built to serve one page's exact layout becomes wrong the moment the
layout changes, and useless to anything else.

Two rules hold throughout:

**Everything that can grow is paginated.** A scan carries around a hundred
evidence records and, against a real API, a finding could carry hundreds of
observations. An endpoint that returns "all of them" is a denial of service
against your own dashboard the first time it meets a large target.

**No N+1 queries.** Fetching twenty scans and then asking the database for
each one's severity counts in turn is twenty-one round trips to render one
page. The aggregate queries here run once for the whole page, keyed by the
ids on it.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session, selectinload

from server.api.deps import get_session
from server.api.schemas import (
    DetectionPolicyOut,
    EvidenceDetail,
    EvidenceSummary,
    FindingDetail,
    FindingSummary,
    ObservationOut,
    Page,
    ScanDetail,
    ScanSummary,
    TargetOut,
)
from server.models import (
    Evaluation,
    EvidenceRecord,
    Finding,
    Observation,
    Scan,
    ScanStatus,
    Target,
)

router = APIRouter(prefix="/api")


def _count(session: Session, statement: Select) -> int:
    """Count the rows a query would return, without fetching them."""
    return session.scalar(
        select(func.count()).select_from(statement.subquery())
    ) or 0


def _duration(scan: Scan) -> float | None:
    """Wall-clock seconds for a scan, when both ends are known."""
    if scan.started_at is None or scan.finished_at is None:
        return None
    return (scan.finished_at - scan.started_at).total_seconds()


def _severity_counts(session: Session, scan_ids: list[int]) -> dict[int, dict[str, int]]:
    """Severity histogram per scan, for a whole page of scans in one query."""
    if not scan_ids:
        return {}

    rows = session.execute(
        select(Finding.scan_id, Finding.severity, func.count())
        .where(Finding.scan_id.in_(scan_ids))
        .group_by(Finding.scan_id, Finding.severity)
    ).all()

    counts: dict[int, dict[str, int]] = {scan_id: {} for scan_id in scan_ids}
    for scan_id, severity, total in rows:
        counts[scan_id][severity.value] = total
    return counts


def _f1_scores(session: Session, scan_ids: list[int]) -> dict[int, float | None]:
    """The as-run F1 for each scan that has been scored, in one query."""
    if not scan_ids:
        return {}
    rows = session.execute(
        select(Evaluation.scan_id, Evaluation.as_run_f1).where(
            Evaluation.scan_id.in_(scan_ids)
        )
    ).all()
    return {scan_id: value for scan_id, value in rows}


def _scan_summary(
    scan: Scan,
    severity_counts: dict[str, int],
    f1: float | None,
) -> ScanSummary:
    """Assemble the list-shaped view of one scan."""
    return ScanSummary(
        id=scan.id,
        target_id=scan.target_id,
        target_base_url=scan.target.base_url,
        status=scan.status,
        source=scan.source,
        generated_at=scan.generated_at,
        started_at=scan.started_at,
        finished_at=scan.finished_at,
        duration_seconds=_duration(scan),
        total_findings=scan.total_findings,
        affected_endpoints=scan.affected_endpoints,
        total_observations=scan.total_observations,
        detection_policy=DetectionPolicyOut(
            min_confidence=scan.min_confidence,
            require_owner_control=scan.require_owner_control,
            allow_state_changing=scan.allow_state_changing,
        ),
        findings_by_severity=severity_counts,
        f1=f1,
        error=scan.error,
    )


@router.get("/targets", response_model=list[TargetOut], tags=["targets"])
def list_targets(session: Session = Depends(get_session)) -> Any:
    """Every API that has been scanned."""
    return session.scalars(select(Target).order_by(Target.base_url)).all()


@router.get("/scans", response_model=Page[ScanSummary], tags=["scans"])
def list_scans(
    session: Session = Depends(get_session),
    target_id: int | None = Query(default=None, description="Filter to one target."),
    scan_status: ScanStatus | None = Query(
        default=None, alias="status", description="Filter by lifecycle state."
    ),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> Any:
    """Scans, newest first.

    Newest first because the question a monitoring view asks is "what is the
    situation now", and the answer is the most recent scan. Chronological
    order is available by walking back through the pages.
    """
    statement = select(Scan)
    if target_id is not None:
        statement = statement.where(Scan.target_id == target_id)
    if scan_status is not None:
        statement = statement.where(Scan.status == scan_status)

    total = _count(session, statement)
    scans = session.scalars(
        statement.options(selectinload(Scan.target))
        .order_by(Scan.generated_at.desc(), Scan.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()

    ids = [scan.id for scan in scans]
    severities = _severity_counts(session, ids)
    scores = _f1_scores(session, ids)

    return Page[ScanSummary](
        items=[
            _scan_summary(scan, severities.get(scan.id, {}), scores.get(scan.id))
            for scan in scans
        ],
        total=total,
        limit=limit,
        offset=offset,
    )


def _load_scan(session: Session, scan_id: int) -> Scan:
    """Fetch one scan or raise a 404 that names what was missing."""
    scan = session.get(
        Scan,
        scan_id,
        options=[
            selectinload(Scan.target),
            selectinload(Scan.findings),
            selectinload(Scan.evaluations),
        ],
    )
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"no scan with id {scan_id}",
        )
    return scan


@router.get("/scans/{scan_id}", response_model=ScanDetail, tags=["scans"])
def get_scan(scan_id: int, session: Session = Depends(get_session)) -> Any:
    """One scan, with its coverage block, accuracy, and findings."""
    scan = _load_scan(session, scan_id)

    severities = _severity_counts(session, [scan.id]).get(scan.id, {})
    evaluation = scan.evaluations[0] if scan.evaluations else None
    evidence_count = session.scalar(
        select(func.count())
        .select_from(EvidenceRecord)
        .where(EvidenceRecord.scan_id == scan.id)
    )

    summary = _scan_summary(
        scan, severities, evaluation.as_run_f1 if evaluation else None
    )

    return ScanDetail(
        **summary.model_dump(),
        scanner_version=scan.scanner_version,
        report_schema_version=scan.report_schema_version,
        config_source=scan.config_source,
        report_path=scan.report_path,
        evidence_log_path=scan.evidence_log_path,
        evidence_count=evidence_count or 0,
        coverage=scan.coverage,
        evaluation=evaluation,
        findings=sorted(
            (FindingSummary.model_validate(item) for item in scan.findings),
            key=lambda item: (item.endpoint_key, item.vulnerability_class.value),
        ),
    )


@router.get("/findings", response_model=Page[FindingSummary], tags=["findings"])
def list_findings(
    session: Session = Depends(get_session),
    scan_id: int | None = Query(default=None),
    endpoint_key: str | None = Query(
        default=None, description="Exact endpoint, e.g. 'GET /vulnerable/documents/{document_id}'."
    ),
    finding_ref: str | None = Query(
        default=None,
        description="Module 2's stable identifier, e.g. 'F-BOLA-1d02f1'. "
        "Filtering by it across scans is how a single defect's history is read.",
    ),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> Any:
    """Findings across scans, most severe first.

    Left un-scoped to a scan on purpose. ``finding_ref`` is stable across
    runs, so filtering by it returns the same defect as seen by every scan
    that met it — the raw material for the history view in step 3.8.
    """
    statement = select(Finding)
    if scan_id is not None:
        statement = statement.where(Finding.scan_id == scan_id)
    if endpoint_key is not None:
        statement = statement.where(Finding.endpoint_key == endpoint_key)
    if finding_ref is not None:
        statement = statement.where(Finding.finding_ref == finding_ref)

    total = _count(session, statement)
    findings = session.scalars(
        statement.order_by(Finding.scan_id.desc(), Finding.endpoint_key)
        .limit(limit)
        .offset(offset)
    ).all()

    return Page[FindingSummary](
        items=[FindingSummary.model_validate(item) for item in findings],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/findings/{finding_id}", response_model=FindingDetail, tags=["findings"])
def get_finding(finding_id: int, session: Session = Depends(get_session)) -> Any:
    """One finding, with every observation and whether its evidence is stored.

    ``evidence_available`` is resolved here rather than left to the client.
    The reference is a string, not a foreign key, because a report can be
    ingested without its log; so the honest answer is looked up, once for the
    whole finding, and reported per observation.
    """
    finding = session.get(
        Finding,
        finding_id,
        options=[selectinload(Finding.observations), selectinload(Finding.scan)],
    )
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"no finding with id {finding_id}",
        )

    references = [item.evidence_ref for item in finding.observations]
    stored: set[str] = set()
    if references:
        stored = set(
            session.scalars(
                select(EvidenceRecord.evidence_ref).where(
                    EvidenceRecord.scan_id == finding.scan_id,
                    EvidenceRecord.evidence_ref.in_(references),
                )
            ).all()
        )

    observations = []
    for item in finding.observations:
        payload = ObservationOut.model_validate(item)
        observations.append(
            payload.model_copy(
                update={"evidence_available": item.evidence_ref in stored}
            )
        )

    summary = FindingSummary.model_validate(finding)
    return FindingDetail(
        **summary.model_dump(),
        class_name=finding.class_name,
        owasp_api_id=finding.owasp_api_id,
        cwe=finding.cwe,
        detection_rule=finding.detection_rule,
        rationale=finding.rationale,
        endpoint_scan_generated_at=finding.scan.generated_at,
        observations=observations,
    )


@router.get(
    "/scans/{scan_id}/evidence",
    response_model=Page[EvidenceSummary],
    tags=["evidence"],
)
def list_evidence(
    scan_id: int,
    session: Session = Depends(get_session),
    identity: str | None = Query(default=None, description="Filter by caller."),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> Any:
    """Every exchange recorded during a scan, in the order it happened.

    Bodies are omitted here and served by the single-record endpoint. A scan
    of a real API records thousands of exchanges, and a listing that carried
    every response body would be measured in megabytes.
    """
    _load_scan(session, scan_id)

    statement = select(EvidenceRecord).where(EvidenceRecord.scan_id == scan_id)
    if identity is not None:
        statement = statement.where(EvidenceRecord.identity == identity)

    total = _count(session, statement)
    records = session.scalars(
        statement.order_by(EvidenceRecord.id).limit(limit).offset(offset)
    ).all()

    return Page[EvidenceSummary](
        items=[EvidenceSummary.model_validate(item) for item in records],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/scans/{scan_id}/evidence/{evidence_ref}",
    response_model=EvidenceDetail,
    tags=["evidence"],
)
def get_evidence(
    scan_id: int,
    evidence_ref: str,
    session: Session = Depends(get_session),
) -> Any:
    """One recorded exchange in full — the end of the traceability chain.

    A finding names its observations, an observation names this reference,
    and this endpoint returns the request and response that produced it. That
    chain is what separates a reported flaw from an assertion.

    Scoped by scan because evidence identifiers restart at ``ev-00001`` for
    every run: ``ev-00099`` alone names nothing.
    """
    record = session.scalar(
        select(EvidenceRecord).where(
            EvidenceRecord.scan_id == scan_id,
            EvidenceRecord.evidence_ref == evidence_ref,
        )
    )
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=(
                f"scan {scan_id} has no evidence record {evidence_ref!r}; "
                "the evidence log may not have been loaded with the report"
            ),
        )
    return record