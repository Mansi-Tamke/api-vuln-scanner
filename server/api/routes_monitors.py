"""Monitor endpoints: define what gets watched, and how often.

A monitor is a standing instruction — "scan this target every N seconds" —
stored in the database rather than held by whatever process happens to be
running. Step 3.9b adds the thread that acts on these rows; this module is
how they come to exist.

Three rules are enforced here rather than left to the caller:

**A floor on the interval.** Each cycle sends authenticated, potentially
state-changing traffic at the target. A monitor set to one second would be a
sustained request flood against an API the operator believes they are merely
observing, and against a real system the difference between monitoring and a
denial-of-service is the interval. The floor is a deliberate constraint, not
a performance guard.

**One monitor per target.** Enforced by a UNIQUE constraint in the schema and
reported here as a conflict, so the caller gets an explanation instead of an
integrity error.

**The schedule is recomputed whenever the interval changes.** Editing an
interval without moving ``next_run_at`` would leave the monitor waiting out
the old schedule once more before adopting the new one — the change would
appear to have been ignored.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.api.deps import get_session
from server.db import session_scope
from server.models import Monitor, Target

router = APIRouter(prefix="/api/monitors", tags=["monitors"])

#: Shortest permitted interval, in seconds. A scan of the local testbed takes
#: about five; anything below a minute would mean the next cycle starting
#: almost as soon as the last finished, which is a load generator wearing a
#: monitor's name.
MIN_INTERVAL_SECONDS = 60

#: Longest permitted interval — one week. Beyond this a monitor is not
#: monitoring, and the operator almost certainly meant to disable it instead.
MAX_INTERVAL_SECONDS = 7 * 24 * 60 * 60


def _now() -> datetime:
    return datetime.now(timezone.utc)


class MonitorCreate(BaseModel):
    """Request to start watching a target."""

    target_id: int = Field(description="Target to watch. Must already exist.")
    interval_seconds: int = Field(
        default=300,
        ge=MIN_INTERVAL_SECONDS,
        le=MAX_INTERVAL_SECONDS,
        description=(
            f"Seconds between scans. Minimum {MIN_INTERVAL_SECONDS}: each cycle "
            "sends real authenticated traffic at the target."
        ),
    )
    label: str | None = Field(default=None, max_length=128)
    enabled: bool = True
    evaluate: bool = Field(
        default=True,
        description="Score each scan against the ground-truth manifest.",
    )
    start_immediately: bool = Field(
        default=True,
        description="Schedule the first scan now rather than one interval from now.",
    )


class MonitorUpdate(BaseModel):
    """Partial change to an existing monitor. Omitted fields are left alone."""

    interval_seconds: int | None = Field(
        default=None, ge=MIN_INTERVAL_SECONDS, le=MAX_INTERVAL_SECONDS
    )
    label: str | None = Field(default=None, max_length=128)
    enabled: bool | None = None
    evaluate: bool | None = None


class MonitorOut(BaseModel):
    """A monitor and its current schedule."""

    id: int
    target_id: int
    target_base_url: str
    label: str | None
    enabled: bool
    interval_seconds: int
    evaluate: bool
    created_at: datetime
    updated_at: datetime
    last_run_at: datetime | None
    next_run_at: datetime | None
    seconds_until_next: float | None = Field(
        default=None,
        description="Negative when the monitor is overdue — the scheduler has "
        "not reached it yet, or is not running.",
    )
    last_scan_id: int | None
    last_error: str | None
    consecutive_failures: int
    healthy: bool = Field(
        description="False when the last cycle failed. A monitor is not "
        "healthy merely because it is enabled.",
    )

    @classmethod
    def of(cls, monitor: Monitor) -> "MonitorOut":
        remaining = None
        if monitor.next_run_at is not None:
            remaining = (monitor.next_run_at - _now()).total_seconds()
        return cls(
            id=monitor.id,
            target_id=monitor.target_id,
            target_base_url=monitor.target.base_url,
            label=monitor.label,
            enabled=monitor.enabled,
            interval_seconds=monitor.interval_seconds,
            evaluate=monitor.evaluate,
            created_at=monitor.created_at,
            updated_at=monitor.updated_at,
            last_run_at=monitor.last_run_at,
            next_run_at=monitor.next_run_at,
            seconds_until_next=remaining,
            last_scan_id=monitor.last_scan_id,
            last_error=monitor.last_error,
            consecutive_failures=monitor.consecutive_failures,
            healthy=monitor.consecutive_failures == 0,
        )


def _load(session: Session, monitor_id: int) -> Monitor:
    monitor = session.get(Monitor, monitor_id)
    if monitor is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"no monitor with id {monitor_id}",
        )
    return monitor


@router.get("", response_model=list[MonitorOut], summary="Every monitor")
def list_monitors(session: Session = Depends(get_session)) -> list[MonitorOut]:
    """All monitors, including disabled ones.

    Disabled monitors are included deliberately: a target someone switched off
    and forgot is exactly the thing an operator needs to be able to see.
    """
    monitors = session.scalars(select(Monitor).order_by(Monitor.id)).all()
    return [MonitorOut.of(item) for item in monitors]


@router.get("/{monitor_id}", response_model=MonitorOut, summary="One monitor")
def get_monitor(
    monitor_id: int, session: Session = Depends(get_session)
) -> MonitorOut:
    return MonitorOut.of(_load(session, monitor_id))


@router.post(
    "",
    response_model=MonitorOut,
    status_code=status.HTTP_201_CREATED,
    summary="Start watching a target",
)
def create_monitor(request: MonitorCreate) -> MonitorOut:
    """Create a monitor for an existing target.

    The target must already exist, which means it must already have been
    scanned once. That is intentional: a monitor is a decision to keep
    watching something you have looked at, and it removes any path by which a
    URL typed into this endpoint becomes traffic sent by the scheduler.
    """
    with session_scope() as session:
        target = session.get(Target, request.target_id)
        if target is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=(
                    f"no target with id {request.target_id}; scan a target once "
                    "before setting up a monitor for it"
                ),
            )

        existing = session.scalar(
            select(Monitor).where(Monitor.target_id == request.target_id)
        )
        if existing is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"target {target.base_url} is already monitored "
                    f"(monitor {existing.id}); edit that one instead"
                ),
            )

        now = _now()
        monitor = Monitor(
            target_id=target.id,
            label=request.label,
            enabled=request.enabled,
            interval_seconds=request.interval_seconds,
            evaluate=request.evaluate,
            created_at=now,
            updated_at=now,
            next_run_at=(
                now
                if request.start_immediately
                else now + timedelta(seconds=request.interval_seconds)
            ),
            consecutive_failures=0,
        )
        session.add(monitor)
        session.flush()
        return MonitorOut.of(monitor)


@router.patch("/{monitor_id}", response_model=MonitorOut, summary="Change a monitor")
def update_monitor(monitor_id: int, request: MonitorUpdate) -> MonitorOut:
    """Change a monitor's interval, label, or enabled state.

    Changing the interval reschedules the next run from now. Leaving
    ``next_run_at`` alone would make the monitor serve out the old schedule
    one final time, so a shortened interval would look like it had been
    ignored.

    Re-enabling a disabled monitor also clears the failure count: the operator
    has intervened, and carrying the old backoff forward would delay the first
    scan that was meant to confirm the fix.
    """
    with session_scope() as session:
        monitor = _load(session, monitor_id)
        now = _now()

        if request.label is not None:
            monitor.label = request.label
        if request.evaluate is not None:
            monitor.evaluate = request.evaluate

        if request.interval_seconds is not None:
            monitor.interval_seconds = request.interval_seconds
            monitor.next_run_at = now + timedelta(seconds=request.interval_seconds)

        if request.enabled is not None:
            was_enabled = monitor.enabled
            monitor.enabled = request.enabled
            if request.enabled and not was_enabled:
                monitor.consecutive_failures = 0
                monitor.last_error = None
                monitor.next_run_at = now

        monitor.updated_at = now
        session.flush()
        return MonitorOut.of(monitor)


@router.delete(
    "/{monitor_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Stop watching a target",
)
def delete_monitor(monitor_id: int) -> None:
    """Delete a monitor.

    Deletes the instruction only. The scans it produced stay: they are the
    record of what the target looked like over time, and that record does not
    become less true because nobody is watching any more.
    """
    with session_scope() as session:
        monitor = _load(session, monitor_id)
        session.delete(monitor)