"use client";

/**
 * Overview: the current state of the watched target.
 *
 * The design rule here is the same one that runs through the scanner: never
 * present a number more confidently than the evidence supports. If scans
 * have been failing, the posture figures describe the last scan that
 * *succeeded*, which may be days old — so that is said plainly at the top
 * rather than left for the reader to work out from a timestamp.
 */

import { useEffect, useState } from "react";
import { api, ApiError } from "@/lib/api";
import type { Meta, PostureSummary } from "@/lib/types";

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"] as const;

const SEVERITY_STYLES: Record<string, string> = {
  critical: "bg-red-950 text-red-200 border-red-800",
  high: "bg-orange-950 text-orange-200 border-orange-800",
  medium: "bg-yellow-950 text-yellow-200 border-yellow-800",
  low: "bg-sky-950 text-sky-200 border-sky-800",
  info: "bg-neutral-800 text-neutral-300 border-neutral-700",
};

function Stat({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="rounded-lg border border-neutral-800 bg-neutral-900 p-4">
      <div className="text-xs uppercase tracking-wide text-neutral-500">
        {label}
      </div>
      <div className="mt-1 text-2xl font-semibold text-neutral-100">{value}</div>
    </div>
  );
}

function rate(value: number | null): string {
  return value === null ? "n/a" : value.toFixed(3);
}

export default function Overview() {
  const [meta, setMeta] = useState<Meta | null>(null);
  const [posture, setPosture] = useState<PostureSummary | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([api.meta(), api.summary()])
      .then(([metaResult, postureResult]) => {
        setMeta(metaResult);
        setPosture(postureResult);
        setError(null);
      })
      .catch((cause) => {
        setError(cause instanceof ApiError ? cause.detail : String(cause));
      });
  }, []);

  if (error) {
    return (
      <main className="min-h-screen bg-neutral-950 p-8">
        <div className="rounded-lg border border-red-800 bg-red-950 p-4 text-red-200">
          <div className="font-semibold">Cannot reach the platform</div>
          <div className="mt-1 text-sm">{error}</div>
        </div>
      </main>
    );
  }

  if (!meta || !posture) {
    return (
      <main className="min-h-screen bg-neutral-950 p-8 text-neutral-500">
        Loading…
      </main>
    );
  }

  const stale = posture.consecutive_failures > 0;

  return (
    <main className="min-h-screen bg-neutral-950 p-8 text-neutral-200">
      <header className="mb-6">
        <h1 className="text-xl font-semibold text-neutral-100">
          API Vulnerability Scanner
        </h1>
        <p className="mt-1 text-sm text-neutral-500">
          {posture.target_base_url} · scanner {meta.scanner_version} · platform{" "}
          {meta.server_version}
        </p>
      </header>

      {stale && (
        <div className="mb-6 rounded-lg border border-amber-800 bg-amber-950 p-4 text-amber-200">
          <div className="font-semibold">These figures are stale</div>
          <div className="mt-1 text-sm">
            {posture.consecutive_failures} scan
            {posture.consecutive_failures === 1 ? " has" : "s have"} failed
            since the last successful one. Everything below describes the last
            scan that completed, not the target&apos;s state now.
          </div>
        </div>
      )}

      <section className="grid grid-cols-2 gap-4 md:grid-cols-4">
        <Stat label="Open findings" value={posture.open_findings} />
        <Stat label="Affected endpoints" value={posture.affected_endpoints} />
        <Stat label="Scans run" value={posture.total_scans} />
        <Stat label="Failed scans" value={posture.failed_scans} />
      </section>

      <section className="mt-6">
        <h2 className="mb-2 text-sm uppercase tracking-wide text-neutral-500">
          By severity
        </h2>
        <div className="flex flex-wrap gap-2">
          {SEVERITY_ORDER.filter((s) => (posture.by_severity[s] ?? 0) > 0).map(
            (severity) => (
              <span
                key={severity}
                className={`rounded-md border px-3 py-1 text-sm ${SEVERITY_STYLES[severity]}`}
              >
                {severity} · {posture.by_severity[severity]}
              </span>
            ),
          )}
          {Object.values(posture.by_severity).every((n) => !n) && (
            <span className="text-sm text-neutral-500">
              No findings in the last completed scan.
            </span>
          )}
        </div>
      </section>

      <section className="mt-6 grid grid-cols-3 gap-4">
        <Stat label="Precision" value={rate(posture.precision)} />
        <Stat label="Recall" value={rate(posture.recall)} />
        <Stat label="F1" value={rate(posture.f1)} />
      </section>

      <p className="mt-4 text-xs text-neutral-600">
        Accuracy is measured against the ground-truth manifest for the last
        completed scan, under detection policy{" "}
        <code className="text-neutral-400">
          min_confidence={posture.detection_policy?.min_confidence ?? "?"},
          allow_state_changing=
          {String(posture.detection_policy?.allow_state_changing)}
        </code>
        .
      </p>
    </main>
  );
}
