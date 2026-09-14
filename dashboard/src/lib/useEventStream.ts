"use client";

/**
 * Subscribe to the platform's Server-Sent Events stream.
 *
 * **Named events do not arrive at `onmessage`.** The server sends frames
 * carrying `event: job.started`, and `EventSource.onmessage` fires only for
 * frames with no `event:` field at all. A hook that listened on `onmessage`
 * would connect successfully and then receive nothing, for ever, with no
 * error to explain it. Each type is therefore registered by name.
 *
 * **Reconnection is the browser's job, not ours.** EventSource retries a
 * dropped connection on its own and sends back the last id it saw, which the
 * server uses to replay the gap. So `onerror` here means "reconnecting", not
 * "broken" — reporting it as a failure would show an alarm during an outage
 * the browser is already fixing.
 */

import { useEffect, useState } from "react";
import { BASE_URL } from "./api";

export interface StreamEvent {
  id: number;
  type: string;
  at: string;
  data: Record<string, unknown>;
}

export type StreamState = "connecting" | "live";

/** Every event type the server publishes. See server/events.py. */
const EVENT_TYPES = [
  "job.queued",
  "job.started",
  "job.succeeded",
  "job.failed",
  "monitor.dispatched",
  "monitor.backoff",
  "scheduler.state",
] as const;

export function useEventStream(keep = 40) {
  const [events, setEvents] = useState<StreamEvent[]>([]);
  const [state, setState] = useState<StreamState>("connecting");

  useEffect(() => {
    const source = new EventSource(`${BASE_URL}/api/events`);

    const record = (message: MessageEvent) => {
      try {
        const parsed = JSON.parse(message.data) as StreamEvent;
        setEvents((previous) => [parsed, ...previous].slice(0, keep));
      } catch {
        // A frame we cannot parse is not worth tearing the stream down for.
      }
    };

    source.onopen = () => setState("live");
    source.onerror = () => setState("connecting");

    for (const type of EVENT_TYPES) {
      source.addEventListener(type, record as EventListener);
    }

    return () => {
      // Without this, navigating away leaves the connection open and the
      // server counts a subscriber that is no longer listening.
      source.close();
    };
  }, [keep]);

  return { events, state };
}