"use client";

/**
 * One scan: what it found, what it looked at, and how accurate it was.
 *
 * The findings table is the obvious half. The half that matters as much is
 * **coverage** -- the endpoints this scan declined to probe, and the
 * scanner's own reason for each. A findings list on its own invites the
 * reader to treat everything absent from it as clean. It is not: some of it
 * was never looked at, and only the engine knows which.
 *
 * Accuracy is shown as two figures for the same reason it is computed as
 * two. "As run" counts every labelled endpoint, so an endpoint the scan was
 * not permitted to test counts against recall. "Detection only" counts just
 * the endpoints it reached. Quoting the second alone flatters the tool;
 * quoting the first alone blames the detector for a safety setting.
 */

import Link from "next/link";
import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { api, ApiError } from "@/lib/api";
import type { ScanDetail } from "@/lib/types";

const SEVERITY_STYLES: Record<string, string> = {
  critical: "bg-red-950 text-red-300 border-red-800",
  high: "bg-orange-950 text-orange-300 border-orange-800",
  medium: "bg-yellow-950 text-yellow-300 border-yellow-800",
  low: "bg-sky-950 text-sky-300 border-sky-800",
  info: "bg-neutral-800 text-neutral-400 border-neutral-700",
};

interface UntestedEntry {
  endpoint_key: string;
  reason: string;
}

/**
 * Pull the untested endpoints out of Module 2's coverage block.
 *
 * Shaped defensively: an older report ingested before the coverage block
 * existed has no such section, and a detail page is not the place to throw
 * over it.
 */
function untestedFrom(coverage: Record<string, unknown> | null): UntestedEntry[] {
  if (!coverage) return [];
  const found: UntestedEntry[] = [];
  for (const section of Object.values(coverage)) {
    const untested = (section as { untested?: unknown })?.untested;
    if (!Array.isArray(untested)) continue;
    for (const entry of untested) {
      if (entry && typeof entry.endpoint_key === "string") {
        found.push({
          endpoint_key: entry.endpoint_key,
          reason: String(entry.reason ?? "not tested"),
        });
      }
    }
  }
  return found;
}

function rate(value: number | null | undefined): string {
  return value === null || value === undefined ? "n/a" : value.toFixed(3);
}

function Field({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div>
      <dt className="text-xs uppercase tracking-wide text-neutral-500">
        {label}
      </dt>
      <dd className="mt-0.5 text-sm text-neutral-200">{value}</dd>
    </div>
  );
}

export default function ScanDetailPage() {
  const params = useParams<{ id: string }>();
  const scanId = Number(params.id);

  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!Number.isFinite(scanId)) {
      setError(`"${params.id}" is not a scan id`);
      return;
    }
    api
      .scan(scanId)
      .then((result) => {
        setScan(result);
        setError(null);
      })
      .catch((cause) =>
        setError(cause instanceof ApiError ? cause.detail : String(cause)),
      );
  }, [scanId, params.id]);

  if (error) {
    return (
      <main className="p-8">
        <Link href="/scans" className="text-sm text-sky-400 hover:underline">
          ← All scans
        </Link>
        <div className="mt-4 rounded-lg border border-red-800 bg-red-950 p-4 text-red-200">
          <div className="font-semibold">Cannot load this scan</div>
          <div className="mt-1 text-sm">{error}</div>
        </div>
      </main>
    );
  }

  if (!scan) {
    return <main className="p-8 text-neutral-500">Loading…</main>;
  }

  const untested = untestedFrom(scan.coverage);

  return (
    <main className="p-8">
      <Link href="/scans" className="text-sm text-sky-400 hover:underline">
        ← All scans
      </Link>

      <header className="mt-4 mb-6">
        <h1 className="text-xl font-semibold text-neutral-100">
          Scan #{scan.id}
        </h1>
        <p className="mt-1 text-sm text-neutral-500">
          {scan.target_base_url} · {new Date(scan.generated_at).toLocaleString()}
        </p>
      </header>

      {scan.status === "failed" && (
        <div className="mb-6 rounded-lg border border-red-800 bg-red-950 p-4 text-red-200">
          <div className="font-semibold">This scan did not complete</div>
          <div className="mt-1 font-mono text-xs">{scan.error}</div>
          <div className="mt-2 text-sm">
            It found nothing because it never reached the target. That is not
            the same as finding nothing.
          </div>
        </div>
      )}

      <dl className="mb-8 grid grid-cols-2 gap-4 rounded-lg border border-neutral-800 bg-neutral-900 p-4 md:grid-cols-4">
        <Field label="Status" value={scan.status} />
        <Field label="Source" value={scan.source} />
        <Field
          label="Took"
          value={
            scan.duration_seconds === null
              ? "—"
              : `${scan.duration_seconds.toFixed(1)}s`
          }
        />
        <Field label="Evidence records" value={scan.evidence_count} />
        <Field
          label="Min confidence"
          value={scan.detection_policy.min_confidence ?? "—"}
        />
        <Field
          label="Owner control required"
          value={String(scan.detection_policy.require_owner_control)}
        />
        <Field
          label="Destructive probes"
          value={
            scan.detection_policy.allow_state_changing ? "permitted" : "refused"
          }
        />
        <Field label="Scanner" value={scan.scanner_version ?? "—"} />
      </dl>

      <section className="mb-8">
        <h2 className="mb-2 text-sm uppercase tracking-wide text-neutral-500">
          Findings ({scan.findings.length})
        </h2>

        {scan.findings.length === 0 ? (
          <p className="text-sm text-neutral-500">
            No findings were reported by this scan.
          </p>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-neutral-800">
            <table className="w-full text-sm">
              <thead className="bg-neutral-900 text-left text-xs uppercase tracking-wide text-neutral-500">
                <tr>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Endpoint</th>
                  <th className="px-4 py-3">Class</th>
                  <th className="px-4 py-3">Confidence</th>
                  <th className="px-4 py-3">Occurrences</th>
                  <th className="px-4 py-3">Reference</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-800">
                {scan.findings.map((finding) => (
                  <tr key={finding.id} className="hover:bg-neutral-900">
                    <td className="px-4 py-3">
                      <span
                        className={`rounded border px-2 py-0.5 text-xs ${
                          SEVERITY_STYLES[finding.severity] ?? ""
                        }`}
                      >
                        {finding.severity}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs">
                      <Link
                        href={`/findings/${finding.id}`}
                        className="text-sky-400 underline-offset-2 hover:underline"
                      >
                        {finding.endpoint_key}
                      </Link>
                    </td>
                    <td className="px-4 py-3 text-neutral-400">
                      {finding.vulnerability_class}
                    </td>
                    <td className="px-4 py-3 text-neutral-500">
                      {finding.confidence}
                    </td>
                    <td className="px-4 py-3 text-neutral-500">
                      {finding.occurrences}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-neutral-600">
                      {finding.finding_ref}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="mb-8">
        <h2 className="mb-2 text-sm uppercase tracking-wide text-neutral-500">
          Not tested ({untested.length})
        </h2>
        {untested.length === 0 ? (
          <p className="text-sm text-neutral-500">
            Every candidate endpoint was probed.
          </p>
        ) : (
          <div className="rounded-lg border border-amber-900 bg-amber-950/40 p-4">
            <p className="mb-3 text-sm text-amber-200">
              These endpoints were not examined. Their absence from the
              findings above is not evidence that they are sound.
            </p>
            <ul className="space-y-2">
              {untested.map((entry) => (
                <li key={entry.endpoint_key} className="text-sm">
                  <div className="font-mono text-xs text-amber-300">
                    {entry.endpoint_key}
                  </div>
                  <div className="text-xs text-neutral-500">{entry.reason}</div>
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>

      {scan.evaluation && (
        <section>
          <h2 className="mb-2 text-sm uppercase tracking-wide text-neutral-500">
            Accuracy against ground truth
          </h2>
          <div className="overflow-x-auto rounded-lg border border-neutral-800">
            <table className="w-full text-sm">
              <thead className="bg-neutral-900 text-left text-xs uppercase tracking-wide text-neutral-500">
                <tr>
                  <th className="px-4 py-3">Basis</th>
                  <th className="px-4 py-3">TP</th>
                  <th className="px-4 py-3">FP</th>
                  <th className="px-4 py-3">TN</th>
                  <th className="px-4 py-3">FN</th>
                  <th className="px-4 py-3">Precision</th>
                  <th className="px-4 py-3">Recall</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-800">
                <tr>
                  <td className="px-4 py-3 text-neutral-300">As run</td>
                  <td className="px-4 py-3">{scan.evaluation.as_run_true_positives}</td>
                  <td className="px-4 py-3">{scan.evaluation.as_run_false_positives}</td>
                  <td className="px-4 py-3">{scan.evaluation.as_run_true_negatives}</td>
                  <td className="px-4 py-3">{scan.evaluation.as_run_false_negatives}</td>
                  <td className="px-4 py-3">{rate(scan.evaluation.as_run_precision)}</td>
                  <td className="px-4 py-3">{rate(scan.evaluation.as_run_recall)}</td>
                </tr>
                <tr>
                  <td className="px-4 py-3 text-neutral-300">Detection only</td>
                  <td className="px-4 py-3">
                    {scan.evaluation.detection_only_true_positives}
                  </td>
                  <td className="px-4 py-3">
                    {scan.evaluation.detection_only_false_positives}
                  </td>
                  <td className="px-4 py-3">
                    {scan.evaluation.detection_only_true_negatives}
                  </td>
                  <td className="px-4 py-3">
                    {scan.evaluation.detection_only_false_negatives}
                  </td>
                  <td className="px-4 py-3">
                    {rate(scan.evaluation.detection_only_precision)}
                  </td>
                  <td className="px-4 py-3">
                    {rate(scan.evaluation.detection_only_recall)}
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <p className="mt-3 text-xs text-neutral-600">
            &quot;As run&quot; counts every labelled endpoint, so one the scan
            was not permitted to probe counts against recall. &quot;Detection
            only&quot; counts just the endpoints it reached. Scored against
            ground-truth manifest {scan.evaluation.manifest_version}.
          </p>
        </section>
      )}
    </main>
  );
}
