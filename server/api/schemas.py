"""Response shapes for the HTTP API.

These are not the database models. They are a deliberate second set of
classes describing what the API *promises to return*, and the separation
earns its keep three ways:

* **The contract is declared, not accidental.** Returning ORM objects
  directly would make every column a public field, so adding an internal
  column would silently change the API, and renaming one would silently break
  every consumer. Here the contract is a file you can read and diff.

* **Nothing leaks by default.** A field absent from these classes is not
  serialised, whatever the row holds.

* **The documentation and the future TypeScript client come from them.**
  FastAPI turns these into the OpenAPI schema at ``/openapi.json``, which is
  what step 3.12 generates the dashboard's typed client from. A field
  described here is a field the front end gets type-checked access to.

Naming: ``...Summary`` is what a list returns, ``...Detail`` is what a single
resource returns. A list of two hundred findings should not carry two hundred
copies of a rationale paragraph nobody has scrolled to yet.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field

from scanner.findings import Confidence, Severity, VulnClass
from server.models import ScanSource, ScanStatus

ItemT = TypeVar("ItemT")


class Page(BaseModel, Generic[ItemT]):
    """One page of results, with enough context to request the next.

    ``total`` is the number of rows matching the filter, not the number
    returned. Without it a client cannot tell "no more results" from "this
    page happened to be short", and cannot render "showing 20 of 340".
    """

    items: list[ItemT]
    total: int
    limit: int
    offset: int


class TargetOut(BaseModel):
    """An API that has been scanned."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    base_url: str
    label: str | None = None
    first_seen_at: datetime
    last_seen_at: datetime


class EvaluationOut(BaseModel):
    """Accuracy of one scan against the ground-truth manifest.

    Rates are nullable, and that is a meaningful distinction rather than
    missing data: 0.0 means every finding was wrong, ``null`` means there were
    no findings to be right or wrong about.
    """

    model_config = ConfigDict(from_attributes=True)

    manifest_version: str
    as_run_true_positives: int
    as_run_false_positives: int
    as_run_true_negatives: int
    as_run_false_negatives: int
    as_run_precision: float | None
    as_run_recall: float | None
    as_run_f1: float | None
    detection_only_true_positives: int
    detection_only_false_positives: int
    detection_only_true_negatives: int
    detection_only_false_negatives: int
    detection_only_precision: float | None
    detection_only_recall: float | None
    detection_only_f1: float | None
    endpoints: list[dict[str, Any]] | None = None


class DetectionPolicyOut(BaseModel):
    """The thresholds a scan ran under.

    Carried on every scan because it changes what the scan's numbers mean. A
    recall of 0.67 and a recall of 1.00 from the same detector against the
    same target differ only by whether state-changing probes were permitted.
    """

    min_confidence: str | None
    require_owner_control: bool | None
    allow_state_changing: bool | None


class ScanSummary(BaseModel):
    """One scan, as it appears in a list."""

    id: int
    target_id: int
    target_base_url: str
    status: ScanStatus
    source: ScanSource
    generated_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    duration_seconds: float | None = Field(
        default=None,
        description="Wall-clock time of the scan. Null for a scan loaded from "
        "a file, where only the moment the report was written is known.",
    )
    total_findings: int
    affected_endpoints: int
    total_observations: int
    detection_policy: DetectionPolicyOut
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    f1: float | None = Field(
        default=None,
        description="as_run F1 from the scan's evaluation, if it was scored.",
    )
    error: str | None = None


class ScanDetail(ScanSummary):
    """One scan, with its coverage block and the findings it reported."""

    scanner_version: str | None = None
    report_schema_version: str | None = None
    config_source: str | None = None
    report_path: str | None = None
    evidence_log_path: str | None = None
    evidence_count: int = 0
    coverage: dict[str, Any] | None = Field(
        default=None,
        description="What the engines examined and did not report: suppressed "
        "candidates, verified controls, and operations never reached. An "
        "endpoint that was tested and correctly refused every unprivileged "
        "caller is a true negative; one that was never reached is unknown, "
        "and collapsing the two would inflate the accuracy figures.",
    )
    evaluation: EvaluationOut | None = None
    findings: list["FindingSummary"] = Field(default_factory=list)


class FindingSummary(BaseModel):
    """One finding, as it appears in a list."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: int
    finding_ref: str
    endpoint_key: str
    method: str
    path: str
    vulnerability_class: VulnClass
    severity: Severity
    confidence: Confidence
    title: str
    occurrences: int


class ObservationOut(BaseModel):
    """One measured exchange supporting a finding."""

    model_config = ConfigDict(from_attributes=True)

    sequence: int
    actor: str
    actor_role: str
    actor_user_id: str
    method: str
    url: str
    status_code: int | None
    object_id: str | None
    object_owner_id: str | None
    control_actor: str | None
    control_status: int | None
    evidence_ref: str
    note: str
    evidence_available: bool = Field(
        default=False,
        description="Whether the referenced exchange is stored and can be "
        "fetched from /api/scans/{scan_id}/evidence/{evidence_ref}. False "
        "means the evidence log was not loaded with the report, not that the "
        "observation is unsupported.",
    )


class FindingDetail(FindingSummary):
    """One finding, with the full argument for it and its evidence."""

    class_name: str
    owasp_api_id: str
    cwe: str
    detection_rule: str
    rationale: str
    endpoint_scan_generated_at: datetime
    observations: list[ObservationOut] = Field(default_factory=list)


class EvidenceSummary(BaseModel):
    """One recorded exchange, without its bodies."""

    model_config = ConfigDict(from_attributes=True)

    evidence_ref: str
    logged_at: datetime
    label: str | None
    identity: str | None
    request_method: str
    request_url: str
    response_status: int | None
    elapsed_ms: float | None
    attempts: int | None
    error: str | None


class EvidenceDetail(EvidenceSummary):
    """One recorded exchange in full.

    Stored and returned exactly as Module 2's evidence log wrote it, already
    redacted: Authorization headers and password fields were replaced before
    the line ever reached disk. This endpoint therefore cannot disclose a
    credential, because the platform layer never held one.
    """

    scan_id: int
    request_headers: dict[str, Any] | None
    request_body: Any | None
    response_headers: dict[str, Any] | None
    response_body: str | None
    response_body_length: int | None