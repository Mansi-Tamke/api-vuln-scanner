"""In-process event bus behind the live stream.

The dashboard should not have to ask "is it done yet?" every second. This
module lets the parts of the platform that *do* things announce them, and
lets the HTTP layer forward those announcements to whoever is watching.

**Events are notifications, not records.** The same rule as the job registry:
PostgreSQL holds what happened, this holds only that it just happened. The
bus lives in one process's memory and is emptied by a restart, which is
correct -- a client that missed something re-reads the API and is whole
again. Nothing is stored only here, so nothing is lost by dropping it.

**A publisher must never wait for a subscriber.** This is the rule the file
exists to enforce. Publishing happens on the scan worker thread and on the
scheduler thread. A browser tab on a slow connection, or one whose user
closed the laptop lid, is a subscriber that has stopped reading. If a
publisher blocked on that subscriber's queue, a stalled dashboard would
become a stalled scan -- a cosmetic problem escalated into a functional one.
So every subscriber gets a bounded queue, and an event that does not fit is
counted and dropped. A subscriber that falls behind loses events; it never
holds anything else up, and its dropped count is reported so the loss is
visible rather than silent.

**Identifiers exist so a reconnect can be repaired.** Every event carries a
monotonic id, and the most recent events are retained. A browser reconnecting
an interrupted stream sends the last id it saw, and the gap can be replayed.
"""

from __future__ import annotations

import asyncio
import threading
import uuid
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

#: Events one subscriber may fall behind by before its queue starts dropping.
#: Generous enough to absorb a burst from a finishing scan, small enough that
#: an abandoned connection cannot grow without bound.
DEFAULT_QUEUE_SIZE = 100

#: How many recent events are retained for replaying to a reconnecting client.
DEFAULT_REPLAY = 50


class EventType(StrEnum):
    """Everything the platform announces.

    Named after what happened, not after which module reported it, so a
    consumer is not coupled to the internal layout of the server.
    """

    JOB_QUEUED = "job.queued"
    JOB_STARTED = "job.started"
    JOB_SUCCEEDED = "job.succeeded"
    JOB_FAILED = "job.failed"
    MONITOR_DISPATCHED = "monitor.dispatched"
    MONITOR_BACKOFF = "monitor.backoff"
    SCHEDULER_STATE = "scheduler.state"


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class Event:
    """One thing that happened, addressed to whoever is watching."""

    event_id: int
    type: EventType
    at: datetime
    data: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.event_id,
            "type": self.type.value,
            "at": self.at.isoformat(),
            "data": self.data,
        }


class Subscriber:
    """One listener's view of the bus.

    Holds a bounded queue together with the event loop that created it. A
    publisher on a worker thread cannot touch an asyncio queue directly, so
    the handover goes through ``call_soon_threadsafe`` -- which schedules the
    put and returns at once, rather than waiting for the loop to run it.
    """

    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        maxsize: int = DEFAULT_QUEUE_SIZE,
    ) -> None:
        self.id = uuid.uuid4().hex[:8]
        self.subscribed_at = _now()
        self.dropped = 0
        self._loop = loop
        self._queue: asyncio.Queue[Event] = asyncio.Queue(maxsize=maxsize)

    def offer(self, event: Event) -> None:
        """Hand an event to this subscriber from any thread. Never blocks."""

        def _put() -> None:
            try:
                self._queue.put_nowait(event)
            except asyncio.QueueFull:
                # This subscriber is not keeping up. Counting the loss is the
                # honest response; blocking here would punish the publisher
                # for the subscriber's slowness.
                self.dropped += 1

        try:
            self._loop.call_soon_threadsafe(_put)
        except RuntimeError:
            # The loop is closed: the client is gone and the connection
            # handler has already stopped. Nothing to deliver to.
            pass

    async def next_event(self, timeout: float) -> Event | None:
        """Wait for the next event, or return None once the timeout passes.

        The timeout is what makes heartbeats possible: the stream handler
        needs to regain control on a quiet bus so it can write a keep-alive
        comment, rather than sitting in a wait a proxy will eventually kill.
        """
        try:
            return await asyncio.wait_for(self._queue.get(), timeout)
        except (asyncio.TimeoutError, TimeoutError):
            return None


class EventBus:
    """Fans announcements out to every open stream.

    The lock guards the subscriber table, the replay buffer, and the id
    counter. It is held only while those are touched -- never while an event
    is handed to a subscriber -- so one slow listener cannot delay delivery
    to the others or block the next publish.
    """

    def __init__(self, replay: int = DEFAULT_REPLAY) -> None:
        self._lock = threading.Lock()
        self._subscribers: dict[str, Subscriber] = {}
        self._recent: deque[Event] = deque(maxlen=replay)
        self._next_id = 1

    def publish(self, event_type: EventType | str, **data: Any) -> Event:
        """Announce something. Safe to call from any thread."""
        with self._lock:
            event = Event(
                event_id=self._next_id,
                type=EventType(event_type),
                at=_now(),
                data=dict(data),
            )
            self._next_id += 1
            self._recent.append(event)
            listeners = list(self._subscribers.values())

        for listener in listeners:
            listener.offer(event)
        return event

    def subscribe(
        self,
        loop: asyncio.AbstractEventLoop | None = None,
        maxsize: int = DEFAULT_QUEUE_SIZE,
    ) -> Subscriber:
        """Register a listener. Must be called from the event loop's thread."""
        listener = Subscriber(loop or asyncio.get_running_loop(), maxsize)
        with self._lock:
            self._subscribers[listener.id] = listener
        return listener

    def unsubscribe(self, listener: Subscriber) -> None:
        """Remove a listener. Safe to call twice."""
        with self._lock:
            self._subscribers.pop(listener.id, None)

    def replay_since(self, last_event_id: int | None) -> list[Event]:
        """Retained events newer than the given id.

        Returns nothing when no id is supplied: a client connecting for the
        first time wants what happens next, not a recap of what it missed
        before it existed.
        """
        if last_event_id is None:
            return []
        with self._lock:
            return [
                event for event in self._recent if event.event_id > last_event_id
            ]

    def status(self) -> dict[str, Any]:
        """Summary for the health endpoint."""
        with self._lock:
            return {
                "subscribers": len(self._subscribers),
                "events_published": self._next_id - 1,
                "buffered": len(self._recent),
                "dropped": sum(item.dropped for item in self._subscribers.values()),
            }


#: One bus per process, shared by every publisher and every open stream.
_bus: EventBus | None = None
_bus_lock = threading.Lock()


def get_bus() -> EventBus:
    """Return the process-wide event bus, creating it on first use."""
    global _bus
    with _bus_lock:
        global _bus
        if _bus is None:
            _bus = EventBus()
        return _bus