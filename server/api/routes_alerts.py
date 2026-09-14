"""Managing alert rules, and inspecting what was sent.

Rules are configuration, so they get ordinary CRUD. Deliveries are history,
so they are read-only: a record of what was announced should not be editable
by the thing being audited.

**The webhook URL is validated, narrowly.** Only absolute http:// and
https:// URLs are accepted. This does not make the endpoint safe -- see the
server-side request forgery note in ``server.delivery`` -- but it rejects the
schemes that have no business here at all (``file://``, ``gopher://``) rather
than discovering them at send time as a confusing stack trace.
"""

from __future__ import annotations

from datetime import datetime
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from scanner.findings import Severity
from server.api.deps import get_session
from server.db import session_scope
from server.delivery import flush
from server.models import (
    AlertDelivery,
    AlertDeliveryStatus,
    AlertRule,
    Target,
)

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


def _validate_webhook(value: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(
            "webhook_url must be an absolute http:// or https:// URL"
        )
    return value


class AlertRuleCreate(BaseModel):
    """Request to start alerting."""

    webhook_url: str = Field(
        description="Absolute http:// or https:// URL to POST alerts to."
    )
    target_id: int | None = Field(
        default=None,
        description="Target to watch. Omit to watch every target.",
    )
    label: str | None = Field(default=None, max_length=128)
    enabled: bool = True
    min_severity: Severity = Field(
        default=Severity.HIGH,
        description="Findings below this severity do not alert.",
    )
    on_new_finding: bool = Field(
        default=True,
        description="Alert when a finding appears that the previous scan "
        "did not have.",
    )
    on_fixed_finding: bool = Field(
        default=False,
        description="Alert when a finding disappears from an endpoint the "
        "later scan actually probed. Off by default: useful while tracking "
        "remediation, noise otherwise.",
    )
    on_scan_failed: bool = Field(
        default=True,
        description="Alert when a scan cannot reach its target. This is the "
        "failure most likely to pass unnoticed, because it produces no "
        "findings to look at.",
    )

    @field_validator("webhook_url")
    @classmethod
    def check_webhook(cls, value: str) -> str:
        return _validate_webhook(value)


class AlertRuleUpdate(BaseModel):
    """Partial change to a rule. Omitted fields are left alone."""

    webhook_url: str | None = None
    label: str | None = Field(default=None, max_length=128)
    enabled: bool | None = None
    min_severity: Severity | None = None
    on_new_finding: bool | None = None
    on_fixed_finding: bool | None = None
    on_scan_failed: bool | None = None

    @field_validator("webhook_url")
    @classmethod
    def check_webhook(cls, value: str | None) -> str | None:
        return None if value is None else _validate_webhook(value)


class AlertRuleOut(BaseModel):
    """A rule as stored."""

    id: int
    target_id: int | None
    label: str | None
    enabled: bool
    min_severity: Severity
    on_new_finding: bool
    on_fixed_finding: bool
    on_scan_failed: bool
    webhook_url: str
    created_at: datetime
    updated_at: datetime
    last_triggered_at: datetime | None
    last_error: str | None
    consecutive_failures: int

    @classmethod
    def of(cls, rule: AlertRule) -> "AlertRuleOut":
        return cls(
            id=rule.id,
            target_id=rule.target_id,
            label=rule.label,
            enabled=rule.enabled,
            min_severity=rule.min_severity,
            on_new_finding=rule.on_new_finding,
            on_fixed_finding=rule.on_fixed_finding,
            on_scan_failed=rule.on_scan_failed,
            webhook_url=rule.webhook_url,
            created_at=rule.created_at,
            updated_at=rule.updated_at,
            last_triggered_at=rule.last_triggered_at,
            last_error=rule.last_error,
            consecutive_failures=rule.consecutive_failures,
        )


class AlertDeliveryOut(BaseModel):
    """One alert and what happened to it."""

    id: int
    rule_id: int
    scan_id: int | None
    dedupe_key: str
    reason: str
    status: AlertDeliveryStatus
    attempts: int
    response_status: int | None
    error: str | None
    created_at: datetime
    delivered_at: datetime | None
    resolved_at: datetime | None
    payload: dict | None

    @classmethod
    def of(cls, delivery: AlertDelivery) -> "AlertDeliveryOut":
        return cls(
            id=delivery.id,
            rule_id=delivery.rule_id,
            scan_id=delivery.scan_id,
            dedupe_key=delivery.dedupe_key,
            reason=delivery.reason,
            status=delivery.status,
            attempts=delivery.attempts,
            response_status=delivery.response_status,
            error=delivery.error,
            created_at=delivery.created_at,
            delivered_at=delivery.delivered_at,
            resolved_at=delivery.resolved_at,
            payload=delivery.payload,
        )


def _load(session: Session, rule_id: int) -> AlertRule:
    rule = session.get(AlertRule, rule_id)
    if rule is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"no alert rule with id {rule_id}",
        )
    return rule


@router.get("/rules", response_model=list[AlertRuleOut], summary="Every rule")
def list_rules(session: Session = Depends(get_session)) -> list[AlertRuleOut]:
    rules = session.scalars(select(AlertRule).order_by(AlertRule.id)).all()
    return [AlertRuleOut.of(rule) for rule in rules]


@router.get("/rules/{rule_id}", response_model=AlertRuleOut, summary="One rule")
def get_rule(
    rule_id: int, session: Session = Depends(get_session)
) -> AlertRuleOut:
    return AlertRuleOut.of(_load(session, rule_id))


@router.post(
    "/rules",
    response_model=AlertRuleOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create an alert rule",
)
def create_rule(request: AlertRuleCreate) -> AlertRuleOut:
    with session_scope() as session:
        if request.target_id is not None:
            if session.get(Target, request.target_id) is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=(
                        f"no target with id {request.target_id}; a rule must "
                        "watch a target this database knows about, or omit "
                        "target_id to watch all of them"
                    ),
                )

        rule = AlertRule(
            target_id=request.target_id,
            label=request.label,
            enabled=request.enabled,
            min_severity=request.min_severity,
            on_new_finding=request.on_new_finding,
            on_fixed_finding=request.on_fixed_finding,
            on_scan_failed=request.on_scan_failed,
            webhook_url=request.webhook_url,
            consecutive_failures=0,
        )
        session.add(rule)
        session.flush()
        return AlertRuleOut.of(rule)


@router.patch(
    "/rules/{rule_id}", response_model=AlertRuleOut, summary="Change a rule"
)
def update_rule(rule_id: int, request: AlertRuleUpdate) -> AlertRuleOut:
    from datetime import timezone

    with session_scope() as session:
        rule = _load(session, rule_id)
        changes = request.model_dump(exclude_unset=True)
        for field, value in changes.items():
            setattr(rule, field, value)
        if changes:
            rule.updated_at = datetime.now(timezone.utc)
        session.flush()
        return AlertRuleOut.of(rule)


@router.delete(
    "/rules/{rule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a rule",
)
def delete_rule(rule_id: int) -> None:
    with session_scope() as session:
        session.delete(_load(session, rule_id))


@router.get(
    "/deliveries",
    response_model=list[AlertDeliveryOut],
    summary="Alerts raised, and what became of them",
)
def list_deliveries(
    session: Session = Depends(get_session),
    rule_id: int | None = Query(default=None),
    status_filter: AlertDeliveryStatus | None = Query(default=None, alias="status"),
    standing_only: bool = Query(
        default=False,
        description="Only alerts not yet resolved — the ones currently "
        "suppressing duplicates.",
    ),
    limit: int = Query(default=100, ge=1, le=1000),
) -> list[AlertDeliveryOut]:
    """Read-only. History is evidence, and evidence is not edited."""
    query = select(AlertDelivery).order_by(AlertDelivery.id.desc()).limit(limit)
    if rule_id is not None:
        query = query.where(AlertDelivery.rule_id == rule_id)
    if status_filter is not None:
        query = query.where(AlertDelivery.status == status_filter)
    if standing_only:
        query = query.where(AlertDelivery.resolved_at.is_(None))
    return [AlertDeliveryOut.of(item) for item in session.scalars(query).all()]


@router.post("/deliveries/flush", summary="Retry outstanding deliveries")
def flush_deliveries() -> dict[str, int]:
    """Attempt every alert still owed a successful send.

    Deliveries are retried automatically after each scan. This is for the
    case where a webhook was fixed and the operator does not want to wait
    for the next cycle.
    """
    sent, still_failing = flush()
    return {"sent": sent, "still_failing": still_failing}