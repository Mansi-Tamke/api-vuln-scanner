"""The live event stream.

Every other endpoint answers a question and closes. This one opens a response
and never finishes it, writing each event as it happens. That is Server-Sent
Events: ordinary HTTP, one direction, text.

**Why not a WebSocket.** A WebSocket is a two-way channel, and this traffic
only ever goes one way — the dashboard already has POST /api/scans for
talking back. SSE also reconnects by itself in every browser and resends the
last id it saw, which is the awkward half of a WebSocket implementation that
would otherwise have to be written by hand.

**Why the heartbeat.** A connection with nothing on it looks identical to a
dead one. Proxies and load balancers close idle connections, and so does a
laptop that suspends. A comment line every few seconds keeps the connection
demonstrably alive and, just as usefully, returns control to this handler so
it can notice a client that has gone and release its subscription.

**What a reconnecting client gets.** The events it missed, if they are still
in the bus's retained buffer. Anything older is not resent: the database is
the record of what happened, and a client that was away that long should
re-read the API rather than be handed a partial story and believe it is
complete.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator

from fastapi import APIRouter, Header, Request
from fastapi.responses import StreamingResponse

from server.events import Event, get_bus

router = APIRouter(prefix="/api", tags=["events"])

#: Seconds of silence before a keep-alive comment is written.
HEARTBEAT_SECONDS = 15.0


def format_event(event: Event) -> str:
    """Render one event in the Server-Sent Events wire format.

    Three fields and a blank line. The blank line is the record separator and
    is what actually delivers the message: without it the browser holds the
    event, waiting for more.
    """
    payload = json.dumps(event.to_dict(), default=str)
    return (
        f"id: {event.event_id}\n"
        f"event: {event.type.value}\n"
        f"data: {payload}\n\n"
    )


async def event_stream(
    request: Request,
    resume_from: int | None,
) -> AsyncIterator[str]:
    """Yield SSE frames until the client disconnects."""
    bus = get_bus()
    subscriber = bus.subscribe()
    try:
        # Sent immediately so a quiet bus is distinguishable from a
        # connection that never opened.
        yield ": connected\n\n"

        for missed in bus.replay_since(resume_from):
            yield format_event(missed)

        while True:
            if await request.is_disconnected():
                break

            event = await subscriber.next_event(HEARTBEAT_SECONDS)
            if event is None:
                yield ": ping\n\n"
                continue

            yield format_event(event)
    finally:
        # Runs whether the loop broke, the client vanished, or the server is
        # shutting down. A subscriber left registered would be handed events
        # forever and counted as a listener that is not listening.
        bus.unsubscribe(subscriber)


@router.get(
    "/events",
    summary="Live stream of platform events",
    response_class=StreamingResponse,
)
async def events(
    request: Request,
    last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
) -> StreamingResponse:
    """Open a Server-Sent Events stream that stays open until the client goes.

    A malformed Last-Event-ID is treated as absent rather than rejected: the
    header is sent by the browser, not by a person, and refusing the
    connection over it would break reconnection for a client that cannot fix
    what it sent.
    """
    try:
        resume_from = int(last_event_id) if last_event_id else None
    except ValueError:
        resume_from = None

    return StreamingResponse(
        event_stream(request, resume_from),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            # Reverse proxies buffer responses by default, which for a stream
            # that never ends means holding every event until never.
            "X-Accel-Buffering": "no",
        },
    )