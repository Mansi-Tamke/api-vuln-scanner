"""Background execution of scans requested over HTTP.

A scan of the testbed takes about five seconds. Against a real API it can take
minutes. An HTTP request that waits for it would hold the connection open the
whole time, time out in most proxies, and give the dashboard nothing to
display while it waited. So the request *starts* the work and returns
immediately with a job identifier; the client polls, or listens on the event
stream in ``server.api.routes_events``.

**A job is not a scan.** The job is the request to do work and lives in this
process's memory; the scan is the durable result and lives in PostgreSQL. If
the server restarts mid-scan the job record is lost — which is honest,
because the work was lost too. Nothing that matters is stored only here.

**One scan at a time, by design.** The executor has a single worker and a
second request for a target already being scanned is refused with a conflict.
This is not a resource optimisation. Both engines reason by comparing what
different identities receive from the same endpoint, and a state-changing
probe from a second scan arriving between those comparisons would change the
target underneath the first one. The result would not be a slow scan; it
would be a wrong one, and the wrongness would be invisible in the report.

**Every transition is announced here, not at the HTTP layer.** The scheduler
starts monitored scans through this same registry, so publishing from inside
it means an autonomous scan reaches a watching dashboard exactly like one a
person requested.

**Alerting runs on its own thread.** A webhook that has gone away costs the
full timeout per attempt. Run inline, that would hold the single scan worker
for as long as a minute and delay the next queued scan — letting someone
else's broken endpoint slow down the scanning. So a finished scan is handed
to a separate worker and the scan thread moves on.
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path
from typing import Any

from server.delivery import process_scan
from server.events import EventType, get_bus
from server.models import ScanStatus
from server.runner import run_scan

logger = logging.getLogger(__name__)

#: How many finished jobs to remember. The scans themselves are permanent;
#: this is only the recent activity a dashboard shows while it is open.
MAX_JOB_HISTORY = 50


class JobState(StrEnum):
    """Lifecycle of a requested scan."""

    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class JobConflict(Exception):
    """Raised when a target already has a scan in flight."""

    def __init__(self, existing: "ScanJob") -> None:
        super().__init__(
            f"a scan of {existing.target} is already {existing.state.value} "
            f"(job {existing.job_id})"
        )
        self.existing = existing


@dataclass(frozen=True)
class ScanJob:
    """One requested scan, and what became of it."""

    job_id: str
    target: str
    config_path: str
    evaluate: bool
    state: JobState
    requested_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    scan_id: int | None = None
    findings: int | None = None
    error: str | None = None

    @property
    def is_active(self) -> bool:
        return self.state in (JobState.QUEUED, JobState.RUNNING)


def _now() -> datetime:
    return datetime.now(timezone.utc)


#: Alerting happens here rather than on the scan worker, so a slow or dead
#: webhook cannot delay the next scan. One worker, so alerts for consecutive
#: scans are processed in order rather than racing each other.
_alert_executor = ThreadPoolExecutor(
    max_workers=1, thread_name_prefix="alert-worker"
)


def _run_alerts(scan_id: int) -> None:
    """Evaluate and deliver alerts for a finished scan.

    Swallows everything. This runs after the scan is already stored and
    already reported; a fault in notification must never be able to change
    the recorded outcome of work that actually succeeded.
    """
    try:
        result = process_scan(scan_id)
        if any(result.values()):
            logger.info("scan %s alerting: %s", scan_id, result)
    except Exception:
        logger.exception("alerting failed for scan %s", scan_id)


def _announce(event_type: EventType, job: ScanJob, **extra: Any) -> None:
    """Publish a job transition, absorbing any failure in doing so.

    The scan is the work; the event is a courtesy to whoever is watching. A
    fault in the notification path must never propagate into the worker and
    fail a scan that actually succeeded, so this swallows and logs instead of
    raising.
    """
    try:
        get_bus().publish(
            event_type,
            job_id=job.job_id,
            target=job.target,
            state=job.state.value,
            scan_id=job.scan_id,
            findings=job.findings,
            error=job.error,
            **extra,
        )
    except Exception:
        logger.exception(
            "could not publish %s for job %s", event_type.value, job.job_id
        )


class JobRegistry:
    """Tracks requested scans and runs them one at a time.

    Every read and write of the job table happens under one lock. The worker
    thread and the request threads touch the same dictionary, and without the
    lock a poll arriving while a job transitions could observe a job that is
    neither running nor finished.

    Events are published outside the lock. Publishing walks the subscriber
    list, and holding the job lock across that would let the notification path
    delay a status poll.
    """

    def __init__(self, max_history: int = MAX_JOB_HISTORY) -> None:
        self._lock = threading.Lock()
        self._jobs: OrderedDict[str, ScanJob] = OrderedDict()
        self._executor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="scan-worker"
        )
        self._max_history = max_history

    def submit(
        self,
        *,
        target: str,
        config_path: str | Path,
        evaluate: bool = True,
    ) -> ScanJob:
        """Queue a scan and return the job immediately.

        Raises:
            JobConflict: if this target already has a queued or running scan.
        """
        with self._lock:
            for job in self._jobs.values():
                if job.is_active and job.target == target:
                    raise JobConflict(job)

            job = ScanJob(
                job_id=uuid.uuid4().hex[:12],
                target=target,
                config_path=str(config_path),
                evaluate=evaluate,
                state=JobState.QUEUED,
                requested_at=_now(),
            )
            self._jobs[job.job_id] = job
            self._prune()

        # Announced before the work is handed to the executor, so that the
        # queued event cannot arrive after the started event it precedes.
        _announce(EventType.JOB_QUEUED, job)
        self._executor.submit(self._run, job.job_id)
        return job

    def get(self, job_id: str) -> ScanJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def list(self) -> list[ScanJob]:
        """Every remembered job, most recently requested first."""
        with self._lock:
            return sorted(
                self._jobs.values(),
                key=lambda item: item.requested_at,
                reverse=True,
            )

    def active(self) -> ScanJob | None:
        """The job currently queued or running, if there is one."""
        with self._lock:
            for job in self._jobs.values():
                if job.is_active:
                    return job
        return None

    def _update(self, job_id: str, **changes) -> ScanJob | None:
        """Apply changes and return the updated job, or None if it is gone."""
        with self._lock:
            existing = self._jobs.get(job_id)
            if existing is None:
                return None
            updated = replace(existing, **changes)
            self._jobs[job_id] = updated
            return updated

    def _prune(self) -> None:
        """Drop the oldest finished jobs once history exceeds the limit.

        Called with the lock held. Active jobs are never dropped: forgetting a
        job that is still running would let a second scan of the same target
        start alongside it.
        """
        finished = [
            job_id for job_id, job in self._jobs.items() if not job.is_active
        ]
        while len(self._jobs) > self._max_history and finished:
            self._jobs.pop(finished.pop(0), None)

    def _run(self, job_id: str) -> None:
        """Worker body. Runs on the executor thread, never in a request."""
        job = self.get(job_id)
        if job is None:
            return

        running = self._update(job_id, state=JobState.RUNNING, started_at=_now())
        if running is not None:
            _announce(EventType.JOB_STARTED, running)

        try:
            result = run_scan(job.config_path, evaluate=job.evaluate)
        except Exception as exc:
            # Deliberately broad. This runs on a worker thread, where an
            # uncaught exception would vanish into the executor and leave the
            # job stuck at "running" forever. Recording the class and message
            # turns a silent hang into a reportable failure.
            crashed = self._update(
                job_id,
                state=JobState.FAILED,
                finished_at=_now(),
                error=f"{type(exc).__name__}: {exc}",
            )
            if crashed is not None:
                _announce(EventType.JOB_FAILED, crashed)
            return

        # A scan that ran but could not reach its target is a failed job with
        # a stored scan row: the row records the outage, the job explains it.
        state = (
            JobState.FAILED
            if result.status is ScanStatus.FAILED
            else JobState.SUCCEEDED
        )
        finished = self._update(
            job_id,
            state=state,
            finished_at=_now(),
            scan_id=result.scan_id,
            findings=result.findings,
            error=result.error,
        )
        if finished is not None:
            _announce(
                EventType.JOB_FAILED
                if state is JobState.FAILED
                else EventType.JOB_SUCCEEDED,
                finished,
                duration_seconds=(
                    (finished.finished_at - finished.started_at).total_seconds()
                    if finished.started_at and finished.finished_at
                    else None
                ),
            )

        # Handed off, not awaited. A failed scan alerts too: a target that
        # stopped answering is exactly the outage worth being told about.
        if finished is not None and finished.scan_id is not None:
            _alert_executor.submit(_run_alerts, finished.scan_id)


#: One registry per process, shared by every request.
_registry: JobRegistry | None = None
_registry_lock = threading.Lock()


def get_registry() -> JobRegistry:
    """Return the process-wide job registry, creating it on first use."""
    global _registry
    with _registry_lock:
        if _registry is None:
            _registry = JobRegistry()
        return _registry