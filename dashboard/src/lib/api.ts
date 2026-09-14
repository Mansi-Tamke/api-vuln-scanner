/**
 * The single place that knows where the platform API lives and how to talk
 * to it.
 *
 * Two rules this file exists to enforce:
 *
 * **Nothing is cached.** Next.js caches `fetch` aggressively by default,
 * which is right for a marketing page and wrong for this. A security
 * dashboard showing a confidently-rendered stale posture is worse than one
 * showing an error: the reader has no way to tell. Every request sets
 * `no-store`.
 *
 * **A failed request throws.** A non-2xx response whose body quietly becomes
 * `undefined` produces a page rendering zeros, which reads as "nothing is
 * wrong". The API already explains itself in a `detail` field; that message
 * is carried through to the screen rather than swallowed.
 */

import type {
  EvidenceDetail,
  FindingDetail,
  FindingSummary,
  Meta,
  Page,
  PostureSummary,
  ScanDetail,
  ScanSummary,
} from "./types";

const BASE_URL =
  process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://127.0.0.1:8020";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly detail: string,
    readonly url: string,
  ) {
    super(detail);
    this.name = "ApiError";
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const url = `${BASE_URL}${path}`;

  let response: Response;
  try {
    response = await fetch(url, { cache: "no-store", ...init });
  } catch {
    // A network-level failure, not an HTTP error: there was no response at
    // all. The most likely cause by far is the API not running, so say so
    // rather than reporting "Failed to fetch".
    throw new ApiError(
      0,
      "the platform API is unreachable — check that `python -m server.api` is running",
      url,
    );
  }

  if (!response.ok) {
    let detail = response.statusText;
    try {
      const body = await response.json();
      if (typeof body?.detail === "string") {
        detail = body.detail;
      } else if (body?.detail) {
        detail = JSON.stringify(body.detail);
      }
    } catch {
      // Body was not JSON. statusText is the best we have.
    }
    throw new ApiError(response.status, detail, url);
  }

  return (await response.json()) as T;
}

export const api = {
  meta: () => request<Meta>("/api/meta"),

  summary: (targetId?: number) =>
    request<PostureSummary>(
      targetId ? `/api/metrics/summary?target_id=${targetId}` : "/api/metrics/summary",
    ),

  scans: (limit = 20, offset = 0) =>
    request<Page<ScanSummary>>(`/api/scans?limit=${limit}&offset=${offset}`),

  scan: (scanId: number) => request<ScanDetail>(`/api/scans/${scanId}`),

  findings: (scanId: number, limit = 100) =>
    request<Page<FindingSummary>>(
      `/api/findings?scan_id=${scanId}&limit=${limit}`,
    ),

  finding: (findingId: number) =>
    request<FindingDetail>(`/api/findings/${findingId}`),

  evidence: (scanId: number, evidenceRef: string) =>
    request<EvidenceDetail>(`/api/scans/${scanId}/evidence/${evidenceRef}`),

  /**
   * Ask for a scan. Returns as soon as the job is queued, not when the scan
   * finishes — the result arrives on the event stream. A 409 here means this
   * target is already being scanned, which is a refusal by design: two
   * overlapping scans would each change the target the other is measuring.
   */
  startScan: () =>
    request<{ job_id: string; state: string; target: string }>("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    }),
};

export { BASE_URL };