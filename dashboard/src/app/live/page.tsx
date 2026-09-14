"use client";

/**
 * Live activity: scans as they happen.
 *
 * Everything else in this dashboard answers "what was found". This answers
 * "what is happening", which is the half a monitoring tool is judged on. A
 * scan started by the scheduler at 3am appears here exactly as one a person
 * asked for, because both are published from the same place in the job
 * registry.
 */

import { useState } from "react";
import Link from "next/link";
import { api, ApiError } from "@/lib/api";
import { useEventStream } from "@/lib/useEventStream";

const TYPE_STYLES: Record<string, string> = {
  "job.queued": "border-neutral-700 text-neutral-400",
  "job.started": "border-sky-800 text-sky-300",
  "job.succeeded": "border-emerald-800 text-emerald-300",
  "job.failed": "border-red-800 text-red-300",
  "monitor.dispatched": "border-violet-800 text-violet-300",
  "monitor.backoff": "border-amber-800 text-amber-300",
  "scheduler.state": "border-neutral-700 text-neutral-500",
};

function describe(event: { type: string; data: Record<string, unknown> }): string {
  const data = event.data;
  switch (event.type) {
    case "job.queued":
      return `scan requested for ${data.target}`;
    case "job.started":
      return `scanning ${data.target}`;
    case "job.succeeded":
      return `finished — ${data.findings} finding(s), scan #${data.scan_id}`;
    case "job.failed":
      return `failed — ${data.error ?? "no reason recorded"}`;
    case "monitor.dispatched":
      return `monitor ${data.monitor_id} fired on schedule`;
    case "monitor.backoff":
      return `monitor ${data.monitor_id} backing off ${data.retry_in_seconds}s after ${data.consecutive_failures} failure(s)`;
    default:
      return JSON.stringify(data);
  }
}

export default function Live() {
  const { events, state } = useEventStream();
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  async function runScan() {
    setBusy(true);
    setNotice(null);
    try {
      const job = await api.startScan();
      setNotice(`Queued job ${job.job_id}. Watch below.`);
    } catch (cause) {
      setNotice(
        cause instanceof ApiError
          ? `${cause.status === 409 ? "Already scanning: " : ""}${cause.detail}`
          : String(cause),
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="p-8">
      <header className="mb-6 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-neutral-100">
            Live activity
          </h1>
          <p className="mt-1 flex items-center gap-2 text-sm text-neutral-500">
            <span
              className={`inline-block h-2 w-2 rounded-full ${
                state === "live"
                  ? "bg-emerald-500"
                  : "animate-pulse bg-amber-500"
              }`}
            />
            {state === "live" ? "connected" : "connecting…"}
          </p>
        </div>

        <button
          type="button"
          onClick={runScan}
          disabled={busy}
          className="rounded-md border border-sky-700 bg-sky-950 px-4 py-2 text-sm text-sky-200 transition hover:bg-sky-900 disabled:opacity-50"
        >
          {busy ? "Requesting…" : "Run a scan now"}
        </button>
      </header>

      {notice && (
        <div className="mb-4 rounded-lg border border-neutral-800 bg-neutral-900 p-3 text-sm text-neutral-300">
          {notice}
        </div>
      )}

      {events.length === 0 ? (
        <p className="text-sm text-neutral-500">
          Nothing yet. Events appear the moment a scan starts — whether you
          asked for it or a monitor did.
        </p>
      ) : (
        <ul className="space-y-2">
          {events.map((event) => (
            <li
              key={event.id}
              className="flex flex-wrap items-center gap-3 rounded-lg border border-neutral-800 bg-neutral-900 p-3"
            >
              <span className="font-mono text-xs text-neutral-600">
                {new Date(event.at).toLocaleTimeString()}
              </span>
              <span
                className={`rounded border px-2 py-0.5 font-mono text-xs ${
                  TYPE_STYLES[event.type] ?? "border-neutral-700 text-neutral-400"
                }`}
              >
                {event.type}
              </span>
              <span className="text-sm text-neutral-300">{describe(event)}</span>
              {typeof event.data.scan_id === "number" && (
                <Link
                  href={`/scans/${event.data.scan_id}`}
                  className="text-xs text-sky-400 hover:underline"
                >
                  view scan →
                </Link>
              )}
            </li>
          ))}
        </ul>
      )}

      <p className="mt-6 text-xs text-neutral-600">
        This is a live connection, not polling. The browser holds it open and
        reconnects by itself if it drops, replaying anything missed.
      </p>
    </main>
  );
}