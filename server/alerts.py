"""Deciding which scan results deserve to reach a person.

The event stream tells whoever is watching. This decides who gets told when
nobody is.

**Alerts are derived from stored scans, never from the event bus.** An alert
asserts that a defect exists, which is a claim about the database and can be
re-derived, re-checked and defended later. Firing from a transient
notification would produce alerts nobody could explain afterwards, because
the thing that caused them would be gone.

**What counts as alert-worthy is not "a finding exists".** A defect that has
been present for six weeks is not news; it was news once. So the unit of
alerting is a *change* -- a finding that is new relative to the previous scan
of the same target -- and the comparison comes from ``server.diffing``, the
same function the /api/metrics/diff endpoint uses. One definition, so this
can never call something new that the dashboard calls persisting.

**The first scan of a target alerts on everything, and that is correct.**
There is no previous scan, so every finding is new. It is safe only because
deduplication is enforced by the database: each defect raises one alert and
then stays quiet. Without that this behaviour would be an alert storm on
every adoption of the tool.

**Deduplication is a partial unique index, not a remembered set.** The
obvious implementation -- keep track of what was already sent -- loses its
memory on restart and re-announces the whole backlog as though it were new.
Here the constraint lives in PostgreSQL and only covers rows that are not yet
resolved, so a second attempt to raise a standing alert is refused by the
database rather than checked for by this module.

This file writes rows and sends nothing. Delivery is ``server.delivery``, so
that deciding and transmitting can fail, be retried, and be tested apart.
"""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from scanner.findings import SEVERITY_ORDER, Severity
from server.diffing import compare
from server.models import (
    AlertDelivery,
    AlertDeliveryStatus,
    AlertRule,
    Finding,
    Scan,
    ScanStatus,
)

logger = logging.getLogger("server.alerts")

#: Why a delivery was raised. Stored on the row so a reader of the table can
#: tell what happened without re-running the rule against data that has since
#: moved on.
REASON_NEW = "new_finding"
REASON_FIXED = "fixed_finding"
REASON_SCAN_FAILED = "scan_failed"


def meets_severity(severity: Severity, minimum: Severity) -> bool:
    """True if a finding is at least as severe as a rule requires.

    Compared through the detector's own ranking rather than by string, so
    "critical" outranks "high" here for exactly the reason it does in the
    report.
    """
    return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[minimum]


def rules_for_target(session: Session, target_id: int | None) -> list[AlertRule]:
    """Enabled rules that watch this target, plus those watching all targets."""
    return list(
        session.scalars(
            select(AlertRule).where(
                AlertRule.enabled.is_(True),
                or_(
                    AlertRule.target_id.is_(None),
                    AlertRule.target_id == target_id,
                ),
            )
        ).all()
    )


def previous_completed_scan(session: Session, scan: Scan) -> Scan | None:
    """The last completed scan of the same target before this one.

    Ordered by id rather than timestamp: an ingested historical report and a
    live run can carry timestamps that disagree with the order they were
    stored in, and "the scan before this one" should mean the one this
    database saw first.
    """
    return session.scalar(
        select(Scan)
        .options(selectinload(Scan.findings))
        .where(
            Scan.target_id == scan.target_id,
            Scan.status == ScanStatus.COMPLETED,
            Scan.id < scan.id,
        )
        .order_by(Scan.id.desc())
        .limit(1)
    )


def finding_payload(
    rule: AlertRule, scan: Scan, finding: Finding, reason: str
) -> dict[str, Any]:
    """The body that will be POSTed for one finding.

    Built and stored now rather than at send time, so a delivery can be
    explained months later without reconstructing it from a database that has
    moved on. Credentials never appear here: this describes the defect and
    links back to the evidence rather than carrying it.
    """
    return {
        "alert": reason,
        "rule": {"id": rule.id, "label": rule.label},
        "target": scan.target.base_url if scan.target else None,
        "scan": {
            "id": scan.id,
            "generated_at": (
                scan.generated_at.isoformat() if scan.generated_at else None
            ),
        },
        "finding": {
            "ref": finding.finding_ref,
            "endpoint": finding.endpoint_key,
            "class": finding.vulnerability_class.value,
            "owasp_api_id": finding.owasp_api_id,
            "cwe": finding.cwe,
            "severity": finding.severity.value,
            "confidence": finding.confidence.value,
            "title": finding.title,
            "occurrences": finding.occurrences,
        },
        "links": {
            "scan": f"/api/scans/{scan.id}",
            "findings": f"/api/findings?scan_id={scan.id}",
        },
    }


def failure_payload(rule: AlertRule, scan: Scan) -> dict[str, Any]:
    """The body POSTed when a scan could not reach its target."""
    return {
        "alert": REASON_SCAN_FAILED,
        "rule": {"id": rule.id, "label": rule.label},
        "target": scan.target.base_url if scan.target else None,
        "scan": {
            "id": scan.id,
            "status": scan.status.value,
            "error": scan.error,
        },
        "links": {"scan": f"/api/scans/{scan.id}"},
    }


def raise_alert(
    session: Session,
    rule: AlertRule,
    scan: Scan,
    reason: str,
    dedupe_key: str,
    payload: dict[str, Any],
) -> AlertDelivery | None:
    """Record an alert, or return None if this one is already standing.

    The duplicate is detected by PostgreSQL refusing the insert, not by a
    query beforehand. A check-then-insert would have a gap between the two
    in which a concurrent caller could insert the same row, and the whole
    point of putting the constraint in the database was to close that gap.

    The insert runs inside a SAVEPOINT (``begin_nested``). Without it, the
    IntegrityError would poison the entire transaction and discard the other
    alerts raised alongside this one -- one duplicate would silently cancel
    every genuine alert in the same scan.
    """
    delivery = AlertDelivery(
        rule_id=rule.id,
        scan_id=scan.id,
        dedupe_key=dedupe_key,
        reason=reason,
        status=AlertDeliveryStatus.PENDING,
        attempts=0,
        payload=payload,
    )
    try:
        with session.begin_nested():
            session.add(delivery)
    except IntegrityError:
        logger.debug(
            "rule %s already has a standing alert for %s", rule.id, dedupe_key
        )
        return None
    return delivery


def resolve_alert(session: Session, rule: AlertRule, dedupe_key: str) -> int:
    """Stamp any standing alert for this key as resolved, re-arming it.

    Returns how many rows were resolved. This is what makes a recurrence
    alert again: while ``resolved_at`` is NULL the partial index suppresses
    duplicates, and setting it lifts the row out of the index entirely.
    """
    from datetime import datetime, timezone

    standing = session.scalars(
        select(AlertDelivery).where(
            AlertDelivery.rule_id == rule.id,
            AlertDelivery.dedupe_key == dedupe_key,
            AlertDelivery.resolved_at.is_(None),
        )
    ).all()

    now = datetime.now(timezone.utc)
    for delivery in standing:
        delivery.resolved_at = now
    return len(standing)


def evaluate_scan(session: Session, scan: Scan) -> list[AlertDelivery]:
    """Decide what this scan is worth telling someone, and record it.

    Returns the deliveries that were newly raised. Ones suppressed as
    duplicates are absent, which is the intended outcome rather than an
    error.
    """
    rules = rules_for_target(session, scan.target_id)
    if not rules:
        return []

    raised: list[AlertDelivery] = []

    # A scan that never reached its target has no findings to compare, and
    # its silence is the thing worth reporting.
    if scan.status is ScanStatus.FAILED:
        key = f"{REASON_SCAN_FAILED}:{scan.target_id}"
        for rule in rules:
            if not rule.on_scan_failed:
                continue
            delivery = raise_alert(
                session, rule, scan, REASON_SCAN_FAILED, key,
                failure_payload(rule, scan),
            )
            if delivery is not None:
                raised.append(delivery)
        return raised

    if scan.status is not ScanStatus.COMPLETED:
        return []

    previous = previous_completed_scan(session, scan)

    if previous is None:
        # First scan of this target: everything is new. Safe because each
        # defect deduplicates to a single alert.
        new_findings = list(scan.findings)
        fixed_findings: list[Finding] = []
    else:
        comparison = compare(previous, scan)
        new_findings = [change.finding for change in comparison.new]
        fixed_findings = [change.finding for change in comparison.fixed]

    for rule in rules:
        # A target that answered is a target that is no longer down.
        resolve_alert(session, rule, f"{REASON_SCAN_FAILED}:{scan.target_id}")

        if rule.on_new_finding:
            for finding in new_findings:
                if not meets_severity(finding.severity, rule.min_severity):
                    continue
                delivery = raise_alert(
                    session, rule, scan, REASON_NEW,
                    f"{REASON_NEW}:{finding.finding_ref}",
                    finding_payload(rule, scan, finding, REASON_NEW),
                )
                if delivery is not None:
                    raised.append(delivery)

        for finding in fixed_findings:
            # Re-arm first, unconditionally: whether or not this rule wants to
            # announce the fix, the old alert must stop suppressing so a
            # recurrence is reported.
            resolve_alert(session, rule, f"{REASON_NEW}:{finding.finding_ref}")

            if not rule.on_fixed_finding:
                continue
            if not meets_severity(finding.severity, rule.min_severity):
                continue
            delivery = raise_alert(
                session, rule, scan, REASON_FIXED,
                f"{REASON_FIXED}:{finding.finding_ref}:{scan.id}",
                finding_payload(rule, scan, finding, REASON_FIXED),
            )
            if delivery is not None:
                raised.append(delivery)

    return raised