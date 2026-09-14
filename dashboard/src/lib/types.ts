/**
 * TypeScript mirrors of the platform API's response shapes.
 *
 * Hand-written rather than generated, and deliberately narrower than the
 * API: a field is listed here only if the dashboard uses it. That keeps the
 * file readable, and an unused field disappearing from the API cannot break
 * a build over something nobody rendered.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";
export type VulnClass = "BOLA" | "BFLA";
export type ScanStatus = "running" | "completed" | "failed";

export interface DetectionPolicy {
  min_confidence: string | null;
  require_owner_control: boolean | null;
  allow_state_changing: boolean | null;
}

export interface Meta {
  service: string;
  server_version: string;
  scanner_version: string;
  counts: {
    targets: number;
    scans: number;
    findings: number;
    evidence: number;
    evaluations: number;
  };
  scans_by_status: Record<string, number>;
  targets: Array<{
    id: number;
    base_url: string;
    label: string | null;
    first_seen_at: string;
    last_seen_at: string;
  }>;
}

export interface PostureSummary {
  target_id: number;
  target_base_url: string;
  latest_scan_id: number | null;
  latest_scan_at: string | null;
  latest_scan_source: string | null;
  detection_policy: DetectionPolicy | null;
  open_findings: number;
  affected_endpoints: number;
  by_severity: Record<string, number>;
  by_class: Record<string, number>;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  total_scans: number;
  completed_scans: number;
  failed_scans: number;
  /**
   * Failed scans since the last completed one. Non-zero means every posture
   * figure above describes the last scan that succeeded, not the target now.
   */
  consecutive_failures: number;
}

export interface ScanSummary {
  id: number;
  target_id: number;
  target_base_url: string;
  status: ScanStatus;
  source: string;
  generated_at: string;
  started_at: string | null;
  finished_at: string | null;
  duration_seconds: number | null;
  total_findings: number;
  affected_endpoints: number;
  total_observations: number;
  detection_policy: DetectionPolicy;
  findings_by_severity: Record<string, number>;
  error: string | null;
}

export interface FindingSummary {
  id: number;
  scan_id: number;
  finding_ref: string;
  endpoint_key: string;
  method: string;
  path: string;
  vulnerability_class: VulnClass;
  severity: Severity;
  confidence: Confidence;
  title: string;
  occurrences: number;
}

export interface Evaluation {
  manifest_version: string;
  as_run_true_positives: number;
  as_run_false_positives: number;
  as_run_true_negatives: number;
  as_run_false_negatives: number;
  as_run_precision: number | null;
  as_run_recall: number | null;
  detection_only_true_positives: number;
  detection_only_false_positives: number;
  detection_only_true_negatives: number;
  detection_only_false_negatives: number;
  detection_only_precision: number | null;
  detection_only_recall: number | null;
}

/**
 * One scan with everything the API knows about it, including the findings
 * themselves. The list endpoint returns counts; this returns the contents.
 */
export interface ScanDetail extends ScanSummary {
  scanner_version: string | null;
  report_schema_version: string | null;
  report_path: string | null;
  evidence_log_path: string | null;
  evidence_count: number;
  /**
   * Module 2's own record of what it declined to probe and why. The reason
   * an endpoint was skipped is knowledge only the engine has, so it is read
   * from here rather than inferred.
   */
  coverage: Record<string, unknown> | null;
  evaluation: Evaluation | null;
  findings: FindingSummary[];
}

export interface Observation {
  sequence: number;
  actor: string;
  actor_role: string;
  actor_user_id: string;
  method: string;
  url: string;
  status_code: number | null;
  object_id: string | null;
  object_owner_id: string | null;
  control_actor: string | null;
  control_status: number | null;
  evidence_ref: string;
  note: string;
  /**
   * False means the evidence log was never loaded alongside the report --
   * not that the observation is unsupported. The distinction matters: one is
   * a missing file, the other would be a missing argument.
   */
  evidence_available: boolean;
}

export interface FindingDetail extends FindingSummary {
  class_name: string;
  owasp_api_id: string;
  cwe: string;
  detection_rule: string;
  rationale: string;
  endpoint_scan_generated_at: string;
  observations: Observation[];
}

/**
 * One recorded HTTP exchange, as Module 2's evidence log wrote it.
 *
 * Already redacted at the source: Authorization headers and password fields
 * were replaced before the line reached disk, so this cannot disclose a
 * credential -- the platform layer never held one.
 */
export interface EvidenceDetail {
  scan_id: number;
  evidence_ref: string;
  logged_at: string;
  label: string | null;
  identity: string | null;
  request_method: string;
  request_url: string;
  request_headers: Record<string, unknown> | null;
  request_body: unknown;
  response_status: number | null;
  response_headers: Record<string, unknown> | null;
  response_body: string | null;
  response_body_length: number | null;
  elapsed_ms: number | null;
  attempts: number | null;
  error: string | null;
}

/** The API's pagination envelope. */
export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}