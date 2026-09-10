"""Metrics endpoints: posture now, accuracy over time, and change between scans.

The endpoints in ``routes.py`` return records. These return *answers to
questions a person actually asks*:

* "What is the situation right now?"           → /api/metrics/summary
* "Is the detector getting better or worse?"   → /api/metrics/accuracy-trend
* "What changed since the last scan?"          → /api/metrics/diff

The diff is where this module earns its place, and it carries the one piece
of reasoning the rest of the platform has been building towards.

A naive diff subtracts two sets of findings and calls whatever disappeared
"fixed". That is wrong in a way that matters. A finding can vanish for two
completely different reasons: the flaw was repaired, or the scan never
looked. Your own data contains exactly this case — the constrained run does
not probe DELETE endpoints at all, so comparing it against a full-permission
run would report a critical BFLA flaw as *fixed* when nobody touched it.

So a disappeared finding is only reported as fixed when the later scan can be
shown to have tested that endpoint. Module 2's coverage block names every
operation it skipped and why, which is what makes the distinction provable
rather than assumed. Anything else is reported separately as ``not_tested``,
carrying the scanner's own stated reason.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from server.api.deps import get_session
from server.api.schemas import DetectionPolicyOut
from server.models import Evaluation, Finding, Scan, ScanStatus, Target

router = APIRouter(prefix="/api/metrics", tags=["metrics"])


# --------------------------------------------------------------------------
# Shapes
# --------------------------------------------------------------------------


class PostureSummary(BaseModel):
    """The current state of a target, as of its most recent completed scan."""

    target_id: int
    target_base_url: str
    latest_scan_id: int | None
    latest_scan_at: datetime | None
    latest_scan_source: str | None
    detection_policy: DetectionPolicyOut | None
    open_findings: int = 0
    affected_endpoints: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_class: dict[str, int] = Field(default_factory=dict)
    precision: float | None = None
    recall: float | None = None
    f1: float | None = None
    total_scans: int = 0
    completed_scans: int = 0
    failed_scans: int = 0
    consecutive_failures: int = Field(
        default=0,
        description="Failed scans since the last completed one. Non-zero means "
        "the posture figures above are stale: they describe the last scan that "
        "succeeded, not the target's state now.",
    )


class AccuracyPoint(BaseModel):
    """One scan's accuracy, with the policy that produced it.

    The policy travels with the point deliberately. Two scans of the same
    target under different settings produce different recall from an
    unchanged detector, and a chart that plotted them as one series would
    show an improvement that never happened.
    """

    scan_id: int
    generated_at: datetime
    min_confidence: str | None
    allow_state_changing: bool | None
    require_owner_control: bool | None
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    precision: float | None
    recall: float | None
    f1: float | None
    detection_only_precision: float | None
    detection_only_recall: float | None
    detection_only_f1: float | None


class AccuracyTrend(BaseModel):
    """A target's accuracy across scans, oldest first."""

    target_id: int
    target_base_url: str
    points: list[AccuracyPoint]
    policies_seen: list[DetectionPolicyOut] = Field(
        default_factory=list,
        description="Distinct detection policies across these points. More "
        "than one means the series is not a like-for-like comparison.",
    )
    comparable: bool = Field(
        description="True when every point ran under the same policy."
    )


class DiffEntry(BaseModel):
    """One finding's fate between two scans."""

    finding_ref: str
    endpoint_key: str
    vulnerability_class: str
    severity: str
    severity_changed_from: str | None = None
    reason: str | None = Field(
        default=None,
        description="For a not_tested entry, the scanner's own stated reason "
        "for skipping the endpoint.",
    )


class PolicyDifference(BaseModel):
    setting: str
    base: Any
    head: Any


class ScanRef(BaseModel):
    scan_id: int
    generated_at: datetime
    status: ScanStatus
    total_findings: int
    detection_policy: DetectionPolicyOut


class ScanDiff(BaseModel):
    """What changed between two scans of the same target."""

    base: ScanRef
    head: ScanRef
    policy_changed: bool
    policy_differences: list[PolicyDifference] = Field(default_factory=list)
    new: list[DiffEntry] = Field(default_factory=list)
    persisting: list[DiffEntry] = Field(default_factory=list)
    fixed: list[DiffEntry] = Field(
        default_factory=list,
        description="Present in the base scan, absent from the head scan, and "
        "the head scan is known to have tested that endpoint.",
    )
    not_tested: list[DiffEntry] = Field(
        default_factory=list,
        description="Present in the base scan and absent from the head scan "
        "only because the head scan never probed that endpoint. Counting "
        "these as fixed would report a repair that did not happen.",
    )
    counts: dict[str, int] = Field(default_factory=dict)
    note: str | None = None


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def _policy_of(scan: Scan) -> DetectionPolicyOut:
    return DetectionPolicyOut(
        min_confidence=scan.min_confidence,
        require_owner_control=scan.require_owner_control,
        allow_state_changing=scan.allow_state_changing,
    )


def _untested_endpoints(scan: Scan) -> dict[str, str]:
    """Endpoints the scan explicitly declined to probe, mapped to the reason.

    Read from Module 2's coverage block rather than inferred. The engine is
    the only component that knows why it skipped an operation, and it records
    that reason precisely so a later reader does not have to guess.
    """
    coverage = scan.coverage or {}
    skipped: dict[str, str] = {}
    for section in ("bfla", "bola"):
        block = coverage.get(section) or {}
        for entry in block.get("untested") or []:
            key = entry.get("endpoint_key")
            if key:
                skipped[key] = entry.get("reason", "not tested")
    return skipped


def _latest_completed(session: Session, target_id: int) -> Scan | None:
    return session.scalar(
        select(Scan)
        .where(Scan.target_id == target_id, Scan.status == ScanStatus.COMPLETED)
        .order_by(Scan.generated_at.desc(), Scan.id.desc())
        .limit(1)
    )


def _require_target(session: Session, target_id: int | None) -> Target:
    """Resolve the target to report on, defaulting to the only one."""
    if target_id is not None:
        target = session.get(Target, target_id)
        if target is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"no target with id {target_id}",
            )
        return target

    targets = session.scalars(select(Target).order_by(Target.id)).all()
    if not targets:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="no targets have been scanned yet",
        )
    if len(targets) > 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "more than one target is stored; pass target_id to say which "
                f"({', '.join(str(item.id) + '=' + item.base_url for item in targets)})"
            ),
        )
    return targets[0]


def _entry(finding: Finding, **extra: Any) -> DiffEntry:
    return DiffEntry(
        finding_ref=finding.finding_ref,
        endpoint_key=finding.endpoint_key,
        vulnerability_class=finding.vulnerability_class.value,
        severity=finding.severity.value,
        **extra,
    )


# --------------------------------------------------------------------------
# Endpoints
# --------------------------------------------------------------------------


@router.get("/summary", response_model=PostureSummary, summary="Situation now")
def summary(
    session: Session = Depends(get_session),
    target_id: int | None = Query(default=None),
) -> PostureSummary:
    """The target's posture as of its most recent completed scan.

    Deliberately based on the most recent *completed* scan rather than the
    most recent scan of any kind. A failed scan knows nothing about the
    target, and letting it zero the counts would render an outage as a clean
    bill of health. ``consecutive_failures`` reports the staleness instead.
    """
    target = _require_target(session, target_id)
    latest = _latest_completed(session, target.id)

    totals = dict(
        session.execute(
            select(Scan.status, func.count())
            .where(Scan.target_id == target.id)
            .group_by(Scan.status)
        ).all()
    )

    consecutive = 0
    recent = session.scalars(
        select(Scan)
        .where(Scan.target_id == target.id)
        .order_by(Scan.generated_at.desc(), Scan.id.desc())
        .limit(50)
    ).all()
    for scan in recent:
        if scan.status is ScanStatus.FAILED:
            consecutive += 1
        elif scan.status is ScanStatus.COMPLETED:
            break

    base = PostureSummary(
        target_id=target.id,
        target_base_url=target.base_url,
        latest_scan_id=None,
        latest_scan_at=None,
        latest_scan_source=None,
        detection_policy=None,
        total_scans=sum(totals.values()),
        completed_scans=totals.get(ScanStatus.COMPLETED, 0),
        failed_scans=totals.get(ScanStatus.FAILED, 0),
        consecutive_failures=consecutive,
    )
    if latest is None:
        return base

    by_severity = dict(
        session.execute(
            select(Finding.severity, func.count())
            .where(Finding.scan_id == latest.id)
            .group_by(Finding.severity)
        ).all()
    )
    by_class = dict(
        session.execute(
            select(Finding.vulnerability_class, func.count())
            .where(Finding.scan_id == latest.id)
            .group_by(Finding.vulnerability_class)
        ).all()
    )
    evaluation = session.scalar(
        select(Evaluation).where(Evaluation.scan_id == latest.id).limit(1)
    )

    return base.model_copy(
        update={
            "latest_scan_id": latest.id,
            "latest_scan_at": latest.generated_at,
            "latest_scan_source": latest.source.value,
            "detection_policy": _policy_of(latest),
            "open_findings": latest.total_findings,
            "affected_endpoints": latest.affected_endpoints,
            "by_severity": {key.value: value for key, value in by_severity.items()},
            "by_class": {key.value: value for key, value in by_class.items()},
            "precision": evaluation.as_run_precision if evaluation else None,
            "recall": evaluation.as_run_recall if evaluation else None,
            "f1": evaluation.as_run_f1 if evaluation else None,
        }
    )


@router.get(
    "/accuracy-trend",
    response_model=AccuracyTrend,
    summary="Precision, recall and F1 across scans",
)
def accuracy_trend(
    session: Session = Depends(get_session),
    target_id: int | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
) -> AccuracyTrend:
    """Every scored scan for a target, oldest first.

    Oldest first because this feeds a chart, and a chart reads left to right.
    """
    target = _require_target(session, target_id)

    rows = session.execute(
        select(Scan, Evaluation)
        .join(Evaluation, Evaluation.scan_id == Scan.id)
        .where(Scan.target_id == target.id, Scan.status == ScanStatus.COMPLETED)
        .order_by(Scan.generated_at.asc(), Scan.id.asc())
        .limit(limit)
    ).all()

    points = [
        AccuracyPoint(
            scan_id=scan.id,
            generated_at=scan.generated_at,
            min_confidence=scan.min_confidence,
            allow_state_changing=scan.allow_state_changing,
            require_owner_control=scan.require_owner_control,
            true_positives=evaluation.as_run_true_positives,
            false_positives=evaluation.as_run_false_positives,
            true_negatives=evaluation.as_run_true_negatives,
            false_negatives=evaluation.as_run_false_negatives,
            precision=evaluation.as_run_precision,
            recall=evaluation.as_run_recall,
            f1=evaluation.as_run_f1,
            detection_only_precision=evaluation.detection_only_precision,
            detection_only_recall=evaluation.detection_only_recall,
            detection_only_f1=evaluation.detection_only_f1,
        )
        for scan, evaluation in rows
    ]

    seen: list[DetectionPolicyOut] = []
    for scan, _ in rows:
        policy = _policy_of(scan)
        if policy not in seen:
            seen.append(policy)

    return AccuracyTrend(
        target_id=target.id,
        target_base_url=target.base_url,
        points=points,
        policies_seen=seen,
        comparable=len(seen) <= 1,
    )


@router.get("/diff", response_model=ScanDiff, summary="What changed between two scans")
def diff(
    session: Session = Depends(get_session),
    target_id: int | None = Query(default=None),
    base_scan_id: int | None = Query(
        default=None, description="Earlier scan. Defaults to the second-newest."
    ),
    head_scan_id: int | None = Query(
        default=None, description="Later scan. Defaults to the newest."
    ),
) -> ScanDiff:
    """Compare two scans and classify every finding's fate.

    Four outcomes, not three. ``fixed`` is reserved for a finding that
    disappeared from an endpoint the later scan actually probed; a finding
    that disappeared because the endpoint was never probed is reported as
    ``not_tested``, with the scanner's own reason attached. Collapsing the two
    would let a safety setting look like a security improvement.
    """
    target = _require_target(session, target_id)

    if base_scan_id is None or head_scan_id is None:
        recent = session.scalars(
            select(Scan)
            .where(Scan.target_id == target.id, Scan.status == ScanStatus.COMPLETED)
            .order_by(Scan.generated_at.desc(), Scan.id.desc())
            .limit(2)
        ).all()
        if len(recent) < 2:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "need two completed scans of this target to compare; "
                    f"found {len(recent)}"
                ),
            )
        head_scan_id = head_scan_id or recent[0].id
        base_scan_id = base_scan_id or recent[1].id

    def load(scan_id: int, label: str) -> Scan:
        scan = session.get(Scan, scan_id, options=[selectinload(Scan.findings)])
        if scan is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"no scan with id {scan_id} (given as {label})",
            )
        return scan

    base_scan = load(base_scan_id, "base_scan_id")
    head_scan = load(head_scan_id, "head_scan_id")

    if base_scan.target_id != head_scan.target_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="the two scans are of different targets and cannot be compared",
        )

    base_findings = {item.finding_ref: item for item in base_scan.findings}
    head_findings = {item.finding_ref: item for item in head_scan.findings}
    skipped_by_head = _untested_endpoints(head_scan)

    new_items = [
        _entry(finding)
        for reference, finding in head_findings.items()
        if reference not in base_findings
    ]

    persisting: list[DiffEntry] = []
    for reference, finding in head_findings.items():
        previous = base_findings.get(reference)
        if previous is None:
            continue
        changed = (
            previous.severity.value
            if previous.severity != finding.severity
            else None
        )
        persisting.append(_entry(finding, severity_changed_from=changed))

    fixed: list[DiffEntry] = []
    not_tested: list[DiffEntry] = []
    for reference, finding in base_findings.items():
        if reference in head_findings:
            continue
        reason = skipped_by_head.get(finding.endpoint_key)
        if reason is not None:
            not_tested.append(_entry(finding, reason=reason))
        else:
            fixed.append(_entry(finding))

    differences = [
        PolicyDifference(setting=name, base=base_value, head=head_value)
        for name, base_value, head_value in (
            (
                "min_confidence",
                base_scan.min_confidence,
                head_scan.min_confidence,
            ),
            (
                "require_owner_control",
                base_scan.require_owner_control,
                head_scan.require_owner_control,
            ),
            (
                "allow_state_changing",
                base_scan.allow_state_changing,
                head_scan.allow_state_changing,
            ),
        )
        if base_value != head_value
    ]

    note = None
    if differences:
        note = (
            "The two scans ran under different detection policies, so this is "
            "not a like-for-like comparison: some differences below reflect "
            "what was tested rather than what changed on the target."
        )
    elif not_tested:
        note = (
            "Some findings are absent from the later scan only because it did "
            "not probe those endpoints. They are listed under not_tested and "
            "must not be read as fixed."
        )

    sort_key = lambda item: (item.endpoint_key, item.vulnerability_class)

    return ScanDiff(
        base=ScanRef(
            scan_id=base_scan.id,
            generated_at=base_scan.generated_at,
            status=base_scan.status,
            total_findings=base_scan.total_findings,
            detection_policy=_policy_of(base_scan),
        ),
        head=ScanRef(
            scan_id=head_scan.id,
            generated_at=head_scan.generated_at,
            status=head_scan.status,
            total_findings=head_scan.total_findings,
            detection_policy=_policy_of(head_scan),
        ),
        policy_changed=bool(differences),
        policy_differences=differences,
        new=sorted(new_items, key=sort_key),
        persisting=sorted(persisting, key=sort_key),
        fixed=sorted(fixed, key=sort_key),
        not_tested=sorted(not_tested, key=sort_key),
        counts={
            "new": len(new_items),
            "persisting": len(persisting),
            "fixed": len(fixed),
            "not_tested": len(not_tested),
        },
        note=note,
    )