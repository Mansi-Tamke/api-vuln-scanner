"""The thread that acts on monitors.

Step 3.9 stores the instruction; this runs it. A background thread wakes
every few seconds, asks the database which monitors are due, and hands each
one to the job registry from step 3.7.

**Why reuse the job registry rather than scan directly.** The registry owns
the guarantee that one target is never scanned twice at once. Routing
scheduled scans through it means a monitor firing while somebody presses
"Scan now" is refused rather than interleaved, and the correctness argument
from 3.7 — that concurrent scans would confound the differential comparison
both engines depend on — holds without being restated in a second place.

**Why the tick does two jobs.** Dispatching is only half of it. A job
finishes on the worker thread minutes later, long after the request that
started it, so each tick first *reaps*: it looks at the jobs it dispatched,
notices which have finished, and writes the outcome back onto the monitor
row. Without that, ``last_scan_id`` and ``consecutive_failures`` would never
be filled in and a monitor could never be described as unhealthy.

**Why failures are backed off.** A target that is down stays down. Re-firing
authenticated, potentially state-changing traffic at it every sixty seconds
is indistinguishable from a low-grade attack, and it fills the database with
identical failure rows that bury the last useful scan. The delay doubles per
consecutive failure up to a cap, and resets the moment a scan succeeds.

**Known limitation, worth stating in the report.** This scheduler lives in
one process. Running two copies of the API would give a target two
schedulers, and although the job registry would refuse the overlapping scan,
each process would count that refusal separately. A multi-process deployment
would need the due-monitor query to take a database-level advisory lock.
Nothing here depends on that today, because the API is a single loopback
process by design.
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from scanner.config import ConfigError, load_config
from server.db import session_scope
from server.events import EventType, get_bus
from server.jobs import JobConflict, JobState, get_registry
from server.models import Monitor, ScanStatus
from server.settings import get_settings

logger = logging.getLogger("server.scheduler")

#: Longest a backed-off monitor waits, however many times it has failed.
#: Half an hour is long enough to stop hammering a dead target and short
#: enough that a target coming back is noticed within one coffee break.
MAX_BACKOFF_SECONDS = 30 * 60

#: Failures beyond this do not lengthen the delay further; the cap above has
#: taken over well before then. Bounded so the multiplier cannot overflow on
#: a monitor left failing for weeks.
MAX_BACKOFF_DOUBLINGS = 6


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _announce(event_type: EventType, **data: object) -> None:
    """Publish a scheduler event, absorbing any failure in doing so.

    This runs on the scheduler thread, inside a database session. An
    exception escaping here would abort the tick and leave monitors
    un-reaped, so a fault in the notification path is logged and dropped
    rather than allowed to break the scheduling it was reporting on.
    """
    try:
        get_bus().publish(event_type, **data)
    except Exception:
        logger.exception("could not publish %s", event_type.value)


def backoff_seconds(interval_seconds: int, consecutive_failures: int) -> int:
    """How long to wait before retrying a monitor that has been failing.

    One failure waits a normal interval — a single blip should not delay the
    next look. Each additional consecutive failure doubles the wait, up to the
    cap.

    Args:
        interval_seconds: The monitor's configured interval.
        consecutive_failures: Failures since the last success, including the
            one that just happened.

    Returns:
        Seconds to wait, never less than the configured interval.
    """
    if consecutive_failures <= 1:
        return interval_seconds
    doublings = min(consecutive_failures - 1, MAX_BACKOFF_DOUBLINGS)
    return min(interval_seconds * (2**doublings), MAX_BACKOFF_SECONDS)


class Scheduler:
    """Runs due monitors on a background thread."""

    def __init__(self, tick_seconds: int = 5) -> None:
        self._tick_seconds = max(1, tick_seconds)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        #: monitor id -> job id, for jobs dispatched and not yet reaped.
        self._in_flight: dict[int, str] = {}
        self._ticks = 0
        self._dispatched = 0

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        """Begin ticking. Safe to call twice; the second call does nothing."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._loop, name="monitor-scheduler", daemon=True
            )
            self._thread.start()
        logger.info("scheduler started (tick %ss)", self._tick_seconds)

    def stop(self, timeout: float = 10.0) -> None:
        """Stop ticking and wait for the thread to finish its current pass.

        A scan already handed to the job registry is not cancelled. It will
        finish and write its scan row; only the monitor bookkeeping for it is
        lost, and the next tick after a restart recovers by observing that the
        monitor has no job in flight.
        """
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=timeout)
        self._thread = None
        logger.info("scheduler stopped")

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def status(self) -> dict:
        """A description of the scheduler, for the health endpoint."""
        with self._lock:
            in_flight = len(self._in_flight)
        return {
            "running": self.running,
            "tick_seconds": self._tick_seconds,
            "ticks": self._ticks,
            "dispatched": self._dispatched,
            "in_flight": in_flight,
        }

    # -- the loop ----------------------------------------------------------

    def _loop(self) -> None:
        # wait() rather than sleep(): a stop request interrupts immediately
        # instead of being noticed up to one whole tick later.
        while not self._stop.wait(self._tick_seconds):
            try:
                self.tick()
            except Exception:
                # A tick that raises must not kill the thread; a scheduler that
                # silently stopped would look exactly like a target with
                # nothing wrong with it.
                logger.exception("scheduler tick failed")

    def tick(self) -> None:
        """One pass: record finished work, then start what is due."""
        self._ticks += 1
        self._reap()
        self._dispatch()

    # -- reaping -----------------------------------------------------------

    def _reap(self) -> None:
        """Write the outcome of finished jobs back onto their monitors."""
        with self._lock:
            pending = dict(self._in_flight)
        if not pending:
            return

        registry = get_registry()
        finished: dict[int, object] = {}
        for monitor_id, job_id in pending.items():
            job = registry.get(job_id)
            if job is None or job.is_active:
                continue
            finished[monitor_id] = job

        if not finished:
            return

        with session_scope() as session:
            for monitor_id, job in finished.items():
                monitor = session.get(Monitor, monitor_id)
                if monitor is None:
                    continue

                monitor.last_scan_id = job.scan_id
                monitor.updated_at = _now()

                if job.state is JobState.SUCCEEDED:
                    monitor.consecutive_failures = 0
                    monitor.last_error = None
                else:
                    monitor.consecutive_failures += 1
                    monitor.last_error = job.error
                    # Push the next run out by the backoff, but never pull it
                    # earlier than it already is.
                    delay = backoff_seconds(
                        monitor.interval_seconds, monitor.consecutive_failures
                    )
                    candidate = _now() + timedelta(seconds=delay)
                    if monitor.next_run_at is None or candidate > monitor.next_run_at:
                        monitor.next_run_at = candidate
                        logger.warning(
                        "monitor %s failed (%s consecutive); next attempt in %ss",
                        monitor_id,
                        monitor.consecutive_failures,
                        delay,
                    )
                    _announce(
                        EventType.MONITOR_BACKOFF,
                        monitor_id=monitor_id,
                        consecutive_failures=monitor.consecutive_failures,
                        retry_in_seconds=delay,
                        next_run_at=monitor.next_run_at.isoformat()
                        if monitor.next_run_at
                        else None,
                        error=job.error,
                        phase="after_scan",
                    )

        with self._lock:
            for monitor_id in finished:
                self._in_flight.pop(monitor_id, None)

    # -- dispatching -------------------------------------------------------

    def _dispatch(self) -> None:
        """Start a scan for every monitor whose time has come."""
        settings = get_settings()
        config_path = settings.scanner_config_file

        with session_scope() as session:
            due = session.scalars(
                select(Monitor)
                .where(
                    Monitor.enabled.is_(True),
                    Monitor.next_run_at.isnot(None),
                    Monitor.next_run_at <= _now(),
                )
                .order_by(Monitor.next_run_at)
            ).all()

            for monitor in due:
                with self._lock:
                    if monitor.id in self._in_flight:
                        continue

                target_url = monitor.target.base_url
                now = _now()

                # The platform runs one scanner.toml. A monitor naming a target
                # that configuration does not point at cannot be honoured, and
                # scanning the configured host instead would send traffic at a
                # system nobody asked about. Refuse, and say so on the monitor.
                try:
                    config = load_config(config_path)
                except ConfigError as exc:
                    self._record_dispatch_failure(
                        monitor, f"scanner configuration unusable: {exc}"
                    )
                    continue

                if config.target.base_url != target_url:
                    self._record_dispatch_failure(
                        monitor,
                        f"monitor watches {target_url} but {config_path.name} "
                        f"points at {config.target.base_url}; refusing to scan "
                        "a target the monitor does not name",
                    )
                    continue

                try:
                    job = get_registry().submit(
                        target=target_url,
                        config_path=config_path,
                        evaluate=monitor.evaluate,
                    )
                except JobConflict:
                    # A scan of this target is already running — most likely a
                    # manual one. Leave next_run_at in the past so the monitor
                    # is picked up again on the next tick, rather than losing
                    # this cycle entirely.
                    logger.info(
                        "monitor %s due but target busy; retrying next tick",
                        monitor.id,
                    )
                    continue

                monitor.last_run_at = now
                monitor.next_run_at = now + timedelta(
                    seconds=monitor.interval_seconds
                )
                monitor.updated_at = now

                with self._lock:
                    self._in_flight[monitor.id] = job.job_id
                    self._dispatched += 1

                logger.info(
                    "monitor %s dispatched job %s for %s",
                    monitor.id,
                    job.job_id,
                    target_url,
                )
                _announce(
                    EventType.MONITOR_DISPATCHED,
                    monitor_id=monitor.id,
                    job_id=job.job_id,
                    target=target_url,
                    interval_seconds=monitor.interval_seconds,
                    next_run_at=monitor.next_run_at.isoformat()
                    if monitor.next_run_at
                    else None,
                )

    def _record_dispatch_failure(self, monitor: Monitor, reason: str) -> None:
        """Mark a monitor that could not even be started, and back it off."""
        monitor.consecutive_failures += 1
        monitor.last_error = reason
        delay = backoff_seconds(
            monitor.interval_seconds, monitor.consecutive_failures
        )
        monitor.next_run_at = _now() + timedelta(seconds=delay)
        monitor.updated_at = _now()
        logger.error("monitor %s not dispatched: %s", monitor.id, reason)
        # Announced separately from the post-scan case: this monitor never
        # reached the target at all, so no job event will explain its silence.
        _announce(
            EventType.MONITOR_BACKOFF,
            monitor_id=monitor.id,
            consecutive_failures=monitor.consecutive_failures,
            retry_in_seconds=delay,
            next_run_at=monitor.next_run_at.isoformat(),
            error=reason,
            phase="before_scan",
        )


#: One scheduler per process.
_scheduler: Scheduler | None = None
_scheduler_lock = threading.Lock()


def get_scheduler() -> Scheduler:
    """Return the process-wide scheduler, creating it on first use."""
    global _scheduler
    with _scheduler_lock:
        if _scheduler is None:
            _scheduler = Scheduler(
                tick_seconds=get_settings().scheduler_tick_seconds
            )
        return _scheduler