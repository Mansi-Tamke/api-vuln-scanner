"""Unit tests for the event bus and the SSE wire format.

The bus has one property worth protecting above the others: a publisher must
never wait for a subscriber. It is published to from the scan worker thread
and the scheduler thread, and a subscriber that stops reading is the normal
case, not the exotic one -- a browser tab behind a suspended laptop. If that
guarantee were ever refactored away the symptom would not be a test failure
but a scan that hangs, days later, for reasons nobody connects to a dashboard.

These tests need no database and no running server. The bus is in-process by
design, so a fresh EventBus per test is the whole world; the module-level
get_bus() singleton is deliberately not used, since tests sharing one bus
would see each other's events.
"""

from __future__ import annotations

import asyncio
import json
import threading
from datetime import datetime, timezone

from server.api.routes_events import format_event
from server.events import Event, EventBus, EventType


def test_publish_assigns_monotonic_ids() -> None:
    bus = EventBus()

    first = bus.publish(EventType.JOB_QUEUED, job_id="a")
    second = bus.publish(EventType.JOB_STARTED, job_id="a")

    assert (first.event_id, second.event_id) == (1, 2)
    assert second.at >= first.at


def test_publishing_with_nobody_listening_is_harmless() -> None:
    """The scan worker publishes whether or not a dashboard is open."""
    bus = EventBus()

    event = bus.publish(EventType.SCHEDULER_STATE, running=True)

    assert event.event_id == 1
    assert bus.status()["subscribers"] == 0
    assert bus.status()["events_published"] == 1


def test_subscriber_receives_published_events() -> None:
    async def scenario() -> Event | None:
        bus = EventBus()
        subscriber = bus.subscribe()
        bus.publish(EventType.JOB_QUEUED, job_id="abc")
        return await subscriber.next_event(timeout=1.0)

    event = asyncio.run(scenario())

    assert event is not None
    assert event.type is EventType.JOB_QUEUED
    assert event.data["job_id"] == "abc"


def test_publish_from_a_worker_thread_reaches_the_subscriber() -> None:
    """The scan worker is not the event loop's thread.

    This is the handover the whole design turns on: a plain queue put from
    another thread would be unsafe, and a blocking one would be worse.
    """

    async def scenario() -> Event | None:
        bus = EventBus()
        subscriber = bus.subscribe()

        worker = threading.Thread(
            target=bus.publish,
            args=(EventType.JOB_STARTED,),
            kwargs={"job_id": "from-thread"},
        )
        worker.start()
        worker.join()

        return await subscriber.next_event(timeout=1.0)

    event = asyncio.run(scenario())

    assert event is not None
    assert event.data["job_id"] == "from-thread"


def test_a_slow_subscriber_drops_rather_than_blocking_the_publisher() -> None:
    """The guarantee this module exists to keep.

    Ten events into a queue of three. The seven that do not fit are counted
    and discarded; publish returns normally every time. A blocking queue here
    would turn an abandoned browser tab into a stalled scan.
    """

    async def scenario() -> tuple[int, dict]:
        bus = EventBus()
        subscriber = bus.subscribe(maxsize=3)

        for index in range(10):
            bus.publish(EventType.JOB_QUEUED, n=index)

        # Give the loop a turn to run every scheduled hand-over.
        await asyncio.sleep(0.05)
        return subscriber.dropped, bus.status()

    dropped, status = asyncio.run(scenario())

    assert dropped == 7
    assert status["dropped"] == 7


def test_replay_returns_only_events_after_the_given_id() -> None:
    bus = EventBus()
    first = bus.publish(EventType.JOB_QUEUED, n=1)
    second = bus.publish(EventType.JOB_STARTED, n=2)
    third = bus.publish(EventType.JOB_SUCCEEDED, n=3)

    replayed = bus.replay_since(first.event_id)

    assert [item.event_id for item in replayed] == [second.event_id, third.event_id]
    assert bus.replay_since(third.event_id) == []


def test_a_first_connection_is_given_no_history() -> None:
    """No Last-Event-ID means a new client, not one that missed everything."""
    bus = EventBus()
    bus.publish(EventType.JOB_QUEUED, n=1)

    assert bus.replay_since(None) == []


def test_the_replay_buffer_is_bounded() -> None:
    """A client away long enough to fall out of the buffer is not lied to.

    It receives what is retained, not a fabricated complete history. The
    database is the record of what happened; this is only a recent tail.
    """
    bus = EventBus(replay=5)
    for index in range(20):
        bus.publish(EventType.JOB_QUEUED, n=index)

    assert bus.status()["buffered"] == 5
    assert len(bus.replay_since(1)) == 5


def test_unsubscribe_is_idempotent() -> None:
    """A stream can end twice: client gone, then the finally block."""

    async def scenario() -> dict:
        bus = EventBus()
        subscriber = bus.subscribe()
        bus.unsubscribe(subscriber)
        bus.unsubscribe(subscriber)
        return bus.status()

    assert asyncio.run(scenario())["subscribers"] == 0


def test_format_event_is_a_complete_sse_frame() -> None:
    event = Event(
        event_id=7,
        type=EventType.JOB_FAILED,
        at=datetime(2026, 9, 12, 14, 0, tzinfo=timezone.utc),
        data={"job_id": "abc", "error": "target unreachable"},
    )

    frame = format_event(event)

    assert frame.startswith("id: 7\n")
    assert "event: job.failed\n" in frame
    # The trailing blank line is the record separator. Without it a browser
    # holds the event, waiting for a continuation that never comes.
    assert frame.endswith("\n\n")

    payload = json.loads(frame.split("data: ", 1)[1].strip())
    assert payload["data"]["error"] == "target unreachable"