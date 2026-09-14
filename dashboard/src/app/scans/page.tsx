"use client";

/**
 * Scan history.
 *
 * The column that earns its place is the detection policy. Two scans of the
 * same target under different policies are not comparable: one that declined
 * to send destructive probes will report fewer findings than one that did,
 * and side by side those rows read as the target improving. Rows whose
 * policy differs from the most recent scan are marked, so a reader is not
 * invited to draw that conclusion.
 */

import Link from "next/link";
import { useEffect, useState } from "react";
import { api, ApiError } from "@/lib/api";
import type { DetectionPolicy, ScanSummary } from "@/lib/types";

const STATUS_STYLES: Record<string, string> = {
  completed: "bg-emerald-950 text-emerald-300 border-emerald-800",
  failed: "bg-red-950 text-red-300 border-red-800",
  running: "bg-sky-950 text-sky-300 border-sky-800",
};

const SEVERITY_STYLES: Record<string, string> = {
  critical: "bg-red-950 text-red-300",
  high: "bg-orange-950 text-orange-300",
  medium: "bg-yellow-950 text-yellow-300",
  low: "bg-sky-950 text-sky-300",
  info: "bg-neutral-800 text-neutral-400",
};

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"] as const;

function samePolicy(a: DetectionPolicy, b: DetectionPolicy): boolean {
  return (
    a.min_confidence === b.min_confidence &&
    a.require_owner_control === b.require_owner_control &&
    a.allow_state_changing === b.allow_state_changing
  );
}

function when(iso: string): string {
  return new Date(iso).toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

export default function Scans() {
  const [scans, setScans] = useState<ScanSummary[] | null>(null);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .scans(50)
      .then((page) => {
        setScans(page.items);
        setTotal(page.total);
        setError(null);
      })
      .catch((cause) =>
        setError(cause instanceof ApiError ? cause.detail : String(cause)),
      );
  }, []);

  if (error) {
    return (
      <main className="p-8">
        <div className="rounded-lg border border-red-800 bg-red-950 p-4 text-red-200">
          <div className="font-semibold">Cannot reach the platform</div>
          <div className="mt-1 text-sm">{error}</div>
        </div>
      </main>
    );
  }

  if (!scans) {
    return <main className="p-8 text-neutral-500">Loading…</main>;
  }

  // The newest completed scan sets the baseline policy. Anything else is
  // flagged rather than silently compared against it.
  const baseline =
    scans.find((scan) => scan.status === "completed")?.detection_policy ?? null;

  return (
    <main className="p-8">
      <header className="mb-6">
        <h1 className="text-xl font-semibold text-neutral-100">Scans</h1>
        <p className="mt-1 text-sm text-neutral-500">
          {scans.length} of {total}, newest first.
        </p>
      </header>

      <div className="overflow-x-auto rounded-lg border border-neutral-800">
        <table className="w-full text-sm">
          <thead className="bg-neutral-900 text-left text-xs uppercase tracking-wide text-neutral-500">
            <tr>
              <th className="px-4 py-3">Scan</th>
              <th className="px-4 py-3">When</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Source</th>
              <th className="px-4 py-3">Findings</th>
              <th className="px-4 py-3">Took</th>
              <th className="px-4 py-3">Policy</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-neutral-800">
            {scans.map((scan) => {
              const comparable =
                baseline === null || samePolicy(scan.detection_policy, baseline);

              return (
                <tr key={scan.id} className="hover:bg-neutral-900">
                  <td className="px-4 py-3 font-mono">
                    <Link
                      href={`/scans/${scan.id}`}
                      className="text-sky-400 underline-offset-2 hover:underline"
                    >
                      #{scan.id}
                    </Link>
                  </td>
                  <td className="px-4 py-3 text-neutral-400">
                    {when(scan.generated_at)}
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`rounded border px-2 py-0.5 text-xs ${
                        STATUS_STYLES[scan.status] ?? ""
                      }`}
                    >
                      {scan.status}
                    </span>
                    {scan.error && (
                      <div
                        className="mt-1 max-w-md truncate text-xs text-red-400"
                        title={scan.error}
                      >
                        {scan.error}
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-3 text-neutral-500">{scan.source}</td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap items-center gap-1">
                      <span className="text-neutral-200">
                        {scan.total_findings}
                      </span>
                      {SEVERITY_ORDER.filter(
                        (s) => (scan.findings_by_severity[s] ?? 0) > 0,
                      ).map((severity) => (
                        <span
                          key={severity}
                          className={`rounded px-1.5 py-0.5 text-xs ${SEVERITY_STYLES[severity]}`}
                        >
                          {severity.slice(0, 4)} {scan.findings_by_severity[severity]}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-3 text-neutral-500">
                    {scan.duration_seconds === null
                      ? "—"
                      : `${scan.duration_seconds.toFixed(1)}s`}
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`font-mono text-xs ${
                        comparable ? "text-neutral-500" : "text-amber-400"
                      }`}
                      title={
                        comparable
                          ? undefined
                          : "Different detection policy from the newest completed scan — finding counts are not comparable."
                      }
                    >
                      {!comparable && "⚠ "}
                      {scan.detection_policy.min_confidence}
                      {scan.detection_policy.allow_state_changing
                        ? " · destructive"
                        : " · read-only"}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <p className="mt-3 text-xs text-neutral-600">
        ⚠ marks a scan run under a different detection policy from the newest
        completed one. Its finding count reflects what it was permitted to
        test, not only what the target does.
      </p>
    </main>
  );
}