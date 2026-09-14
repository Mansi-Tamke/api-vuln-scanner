"use client";

/**
 * One finding, and the exchanges that prove it.
 *
 * A scanner that says "this endpoint is broken" is asking to be believed. A
 * scanner that says "alice asked for bob's document and the server returned
 * it with HTTP 200, here is the request" is not asking for anything -- it is
 * showing its working. This page is where that distinction is made visible,
 * and it is the page an examiner will spend the longest on.
 *
 * Each observation names the identity that made the request, the identity
 * used as the control, and both responses. The control is the load-bearing
 * part of the argument: a non-owner getting 200 could be explained by a
 * broken endpoint, until you see the owner also getting 200 on the same
 * endpoint at the same moment. Then only one explanation is left.
 *
 * Raw exchanges are fetched only when a reader expands one. A finding can
 * carry fifteen observations, and loading every body up front would move a
 * lot of bytes nobody asked to see.
 */

import Link from "next/link";
import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { api, ApiError } from "@/lib/api";
import type { EvidenceDetail, FindingDetail, Observation } from "@/lib/types";

const SEVERITY_STYLES: Record<string, string> = {
  critical: "bg-red-950 text-red-300 border-red-800",
  high: "bg-orange-950 text-orange-300 border-orange-800",
  medium: "bg-yellow-950 text-yellow-300 border-yellow-800",
  low: "bg-sky-950 text-sky-300 border-sky-800",
  info: "bg-neutral-800 text-neutral-400 border-neutral-700",
};

function statusTone(status: number | null): string {
  if (status === null) return "text-neutral-500";
  if (status >= 200 && status < 300) return "text-emerald-400";
  if (status === 401 || status === 403) return "text-sky-400";
  if (status === 404) return "text-neutral-400";
  return "text-amber-400";
}

function pretty(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "string") {
    try {
      return JSON.stringify(JSON.parse(value), null, 2);
    } catch {
      return value;
    }
  }
  return JSON.stringify(value, null, 2);
}

function Block({ title, body }: { title: string; body: string }) {
  return (
    <div>
      <div className="mb-1 text-xs uppercase tracking-wide text-neutral-500">
        {title}
      </div>
      <pre className="max-h-64 overflow-auto rounded border border-neutral-800 bg-neutral-950 p-3 font-mono text-xs text-neutral-300">
        {body}
      </pre>
    </div>
  );
}

function EvidencePanel({
  scanId,
  evidenceRef,
}: {
  scanId: number;
  evidenceRef: string;
}) {
  const [record, setRecord] = useState<EvidenceDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .evidence(scanId, evidenceRef)
      .then(setRecord)
      .catch((cause) =>
        setError(cause instanceof ApiError ? cause.detail : String(cause)),
      );
  }, [scanId, evidenceRef]);

  if (error) {
    return (
      <div className="rounded border border-amber-900 bg-amber-950/40 p-3 text-xs text-amber-300">
        {error}
      </div>
    );
  }

  if (!record) {
    return <div className="text-xs text-neutral-500">Loading exchange…</div>;
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-x-6 gap-y-1 text-xs text-neutral-500">
        <span>
          <span className="text-neutral-600">logged</span>{" "}
          {new Date(record.logged_at).toLocaleString()}
        </span>
        {record.elapsed_ms !== null && (
          <span>
            <span className="text-neutral-600">took</span>{" "}
            {record.elapsed_ms.toFixed(0)}ms
          </span>
        )}
        {record.attempts !== null && (
          <span>
            <span className="text-neutral-600">attempts</span> {record.attempts}
          </span>
        )}
        {record.label && (
          <span>
            <span className="text-neutral-600">label</span> {record.label}
          </span>
        )}
      </div>

      <div className="font-mono text-xs text-neutral-300">
        {record.request_method} {record.request_url}
      </div>

      <div className="grid gap-3 md:grid-cols-2">
        <Block title="Request headers" body={pretty(record.request_headers)} />
        <Block title="Request body" body={pretty(record.request_body)} />
        <Block title="Response headers" body={pretty(record.response_headers)} />
        <Block title="Response body" body={pretty(record.response_body)} />
      </div>

      <p className="text-xs text-neutral-600">
        Redacted by the scanner before this was written to disk: Authorization
        headers and password fields were replaced at capture time, so the
        platform never stored a credential to disclose here.
      </p>
    </div>
  );
}

function ObservationRow({
  observation,
  scanId,
}: {
  observation: Observation;
  scanId: number;
}) {
  const [open, setOpen] = useState(false);

  return (
    <li className="rounded-lg border border-neutral-800 bg-neutral-900">
      <div className="p-4">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
          <span className="text-neutral-200">{observation.actor}</span>
          <span className="rounded bg-neutral-800 px-1.5 py-0.5 text-xs text-neutral-400">
            role {observation.actor_role}
          </span>
          <span className="font-mono text-xs text-neutral-500">
            {observation.method}
          </span>
          <span className={`font-mono text-sm ${statusTone(observation.status_code)}`}>
            HTTP {observation.status_code ?? "—"}
          </span>

          {observation.control_actor && (
            <span className="rounded border border-neutral-700 px-2 py-0.5 text-xs text-neutral-400">
              control: {observation.control_actor} got{" "}
              <span className={statusTone(observation.control_status)}>
                {observation.control_status}
              </span>
            </span>
          )}
        </div>

        <div className="mt-1 font-mono text-xs text-neutral-500">
          {observation.url}
        </div>

        {observation.object_id && (
          <div className="mt-1 text-xs text-neutral-500">
            object {observation.object_id}
            {observation.object_owner_id &&
              ` · owned by user ${observation.object_owner_id}`}
          </div>
        )}

        <p className="mt-2 text-sm text-neutral-400">{observation.note}</p>

        <div className="mt-3 flex items-center gap-3">
          <span className="font-mono text-xs text-neutral-600">
            {observation.evidence_ref}
          </span>
          {observation.evidence_available ? (
            <button
              type="button"
              onClick={() => setOpen(!open)}
              className="rounded border border-neutral-700 px-2 py-1 text-xs text-neutral-300 transition hover:bg-neutral-800"
            >
              {open ? "Hide raw exchange" : "Show raw exchange"}
            </button>
          ) : (
            <span className="text-xs text-neutral-600">
              evidence log not loaded for this scan
            </span>
          )}
        </div>
      </div>

      {open && (
        <div className="border-t border-neutral-800 p-4">
          <EvidencePanel
            scanId={scanId}
            evidenceRef={observation.evidence_ref}
          />
        </div>
      )}
    </li>
  );
}

export default function FindingDetailPage() {
  const params = useParams<{ id: string }>();
  const findingId = Number(params.id);

  const [finding, setFinding] = useState<FindingDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!Number.isFinite(findingId)) {
      setError(`"${params.id}" is not a finding id`);
      return;
    }
    api
      .finding(findingId)
      .then((result) => {
        setFinding(result);
        setError(null);
      })
      .catch((cause) =>
        setError(cause instanceof ApiError ? cause.detail : String(cause)),
      );
  }, [findingId, params.id]);

  if (error) {
    return (
      <main className="p-8">
        <Link href="/scans" className="text-sm text-sky-400 hover:underline">
          ← All scans
        </Link>
        <div className="mt-4 rounded-lg border border-red-800 bg-red-950 p-4 text-red-200">
          <div className="font-semibold">Cannot load this finding</div>
          <div className="mt-1 text-sm">{error}</div>
        </div>
      </main>
    );
  }

  if (!finding) {
    return <main className="p-8 text-neutral-500">Loading…</main>;
  }

  return (
    <main className="p-8">
      <Link
        href={`/scans/${finding.scan_id}`}
        className="text-sm text-sky-400 hover:underline"
      >
        ← Scan #{finding.scan_id}
      </Link>

      <header className="mt-4 mb-6">
        <div className="flex flex-wrap items-center gap-3">
          <span
            className={`rounded border px-2 py-0.5 text-xs ${
              SEVERITY_STYLES[finding.severity] ?? ""
            }`}
          >
            {finding.severity}
          </span>
          <h1 className="text-xl font-semibold text-neutral-100">
            {finding.class_name}
          </h1>
        </div>
        <p className="mt-2 font-mono text-sm text-neutral-400">
          {finding.endpoint_key}
        </p>
        <p className="mt-1 text-xs text-neutral-500">
          {finding.owasp_api_id} · {finding.cwe} · confidence{" "}
          {finding.confidence} · {finding.finding_ref}
        </p>
      </header>

      <section className="mb-6 rounded-lg border border-neutral-800 bg-neutral-900 p-4">
        <h2 className="mb-1 text-xs uppercase tracking-wide text-neutral-500">
          Why this was reported
        </h2>
        <p className="text-sm text-neutral-300">{finding.rationale}</p>
        <p className="mt-2 text-xs text-neutral-600">
          Detection rule:{" "}
          <span className="font-mono text-neutral-500">
            {finding.detection_rule}
          </span>
        </p>
      </section>

      <section>
        <h2 className="mb-1 text-sm uppercase tracking-wide text-neutral-500">
          Evidence ({finding.observations.length} exchanges)
        </h2>
        <p className="mb-3 text-xs text-neutral-600">
          Each row is one request that was actually sent, with the response it
          received. Where a control is shown, that is the comparison the
          detection rests on.
        </p>

        <ul className="space-y-3">
          {finding.observations.map((observation) => (
            <ObservationRow
              key={observation.sequence}
              observation={observation}
              scanId={finding.scan_id}
            />
          ))}
        </ul>
      </section>
    </main>
  );
}
