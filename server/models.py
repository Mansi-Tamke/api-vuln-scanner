"""Relational schema for the platform layer.

A scan report is a nested JSON document: a scan contains findings, a finding
contains observations, and an observation names the evidence record that
proves it. That shape is convenient to write once and awkward to ask
questions of. "Which endpoints were flawed last week and are still flawed
today?" is one join over these tables and a hand-written walk over a folder
of JSON files otherwise.

Two decisions run through the whole schema:

* **Normalised columns for what gets queried, JSONB for what gets replayed.**
  Severity, confidence, endpoint and actor become real columns because the
  dashboard filters and groups by them. The coverage block and the original
  report document are stored whole as JSONB, because they are read back in
  full or not at all, and because a report re-exported in step 3.15 must be
  defensible against the file Module 2 wrote.

* **Nothing is invented here.** Every enumeration is imported from
  ``scanner.findings`` rather than retyped. If Module 2 ever adds a severity
  level, the database learns about it from the same declaration the detector
  uses, instead of drifting quietly out of step with it.

Deleting a scan deletes its findings, observations, and evidence with it
(``ondelete="CASCADE"``). Evidence orphaned from the scan that produced it
could no longer be traced to a target or a moment in time, so keeping it
would preserve bytes and lose the thing that made them evidence.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    Boolean,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from scanner.findings import Confidence, Severity, VulnClass
from server.db import Base


class ScanStatus(StrEnum):
    """Lifecycle of a scan row.

    A scan is inserted as RUNNING before the first request leaves, so that a
    crashed run leaves a visible RUNNING row rather than no row at all. A run
    that vanishes without trace is indistinguishable from a run that was never
    started, and the dashboard would report the target as simply unscanned.
    """

    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class ScanSource(StrEnum):
    """How a scan row entered the database."""

    #: Loaded from a report file that Module 2 had already written.
    INGESTED = "ingested"
    #: Produced by the platform layer running the engines itself.
    LIVE = "live"


def _enum_column(python_enum: type[StrEnum], name: str) -> Enum:
    """Build a stored enumeration from a Python enum.

    Two non-obvious settings:

    ``values_callable`` — by default SQLAlchemy stores an enum member's
    *name*, so ``Severity.CRITICAL`` would land in the database as
    ``"CRITICAL"`` while every report file and every API response says
    ``"critical"``. Storing the value keeps one spelling everywhere.

    ``native_enum=False`` with ``create_constraint=True`` — stored as VARCHAR
    guarded by a CHECK constraint, rather than as a PostgreSQL ENUM type. The
    CHECK still rejects a value the code does not define, so a typo in an
    ingestion script fails loudly at the row that caused it; but adding a new
    member later is an ordinary migration instead of an ``ALTER TYPE`` that
    cannot run inside a transaction. SQLAlchemy 2.0 defaults
    ``create_constraint`` to False, which would leave the column an
    unvalidated string, so it is set explicitly.
    """
    return Enum(
        python_enum,
        # Names the CHECK constraint. Prefixed so it cannot be confused with
        # the column of the same name when a migration or an error mentions it.
        name=f"ck_{name}",
        native_enum=False,
        create_constraint=True,
        length=32,
        validate_strings=True,
        values_callable=lambda members: [member.value for member in members],
    )


class Target(Base):
    """One API that has been scanned, identified by its base URL."""

    __tablename__ = "targets"

    id: Mapped[int] = mapped_column(primary_key=True)
    base_url: Mapped[str] = mapped_column(String(512), unique=True)
    label: Mapped[str | None] = mapped_column(String(128))
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    scans: Mapped[list["Scan"]] = relationship(
        back_populates="target",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class Scan(Base):
    """One execution of the scanner against one target.

    ``fingerprint`` is a SHA-256 digest of the report document. It is unique,
    which is what makes ingestion idempotent: re-running the loader over a
    results folder inserts nothing the second time, so a duplicated scan
    cannot inflate the finding counts on the dashboard.

    The detection policy is copied onto the row rather than left inside the
    JSON, because it changes what the numbers mean. The same target scanned
    with ``allow_state_changing`` false and true gives recall 0.67 and 1.00,
    and a trend chart that plotted both without distinguishing them would show
    a fictional improvement.
    """

    __tablename__ = "scans"
    __table_args__ = (
        Index("ix_scans_target_generated", "target_id", "generated_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True
    )

    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    status: Mapped[ScanStatus] = mapped_column(
        _enum_column(ScanStatus, "scan_status"), default=ScanStatus.COMPLETED
    )
    source: Mapped[ScanSource] = mapped_column(
        _enum_column(ScanSource, "scan_source"), default=ScanSource.INGESTED
    )

    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    scanner_version: Mapped[str | None] = mapped_column(String(32))
    report_schema_version: Mapped[str | None] = mapped_column(String(16))
    config_source: Mapped[str | None] = mapped_column(Text)

    # Detection policy in force for this run.
    min_confidence: Mapped[str | None] = mapped_column(String(16))
    require_owner_control: Mapped[bool | None] = mapped_column(Boolean)
    allow_state_changing: Mapped[bool | None] = mapped_column(Boolean)

    # Headline counts, denormalised so a list page needs no aggregate query.
    total_findings: Mapped[int] = mapped_column(Integer, default=0)
    affected_endpoints: Mapped[int] = mapped_column(Integer, default=0)
    total_observations: Mapped[int] = mapped_column(Integer, default=0)

    report_path: Mapped[str | None] = mapped_column(Text)
    evidence_log_path: Mapped[str | None] = mapped_column(Text)

    coverage: Mapped[dict | None] = mapped_column(JSONB)
    report_json: Mapped[dict | None] = mapped_column(JSONB)
    error: Mapped[str | None] = mapped_column(Text)

    target: Mapped["Target"] = relationship(back_populates="scans")
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    evidence: Mapped[list["EvidenceRecord"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    evaluations: Mapped[list["Evaluation"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class Finding(Base):
    """One authorization defect attributed to one endpoint in one scan.

    ``finding_ref`` is Module 2's content-derived identifier (``F-BOLA-a1b2c3``).
    It is stable across runs by design, which is what lets step 3.8 diff two
    scans and say which flaws are new, which persist, and which were fixed.
    It is unique *within* a scan, not globally: the same defect appearing in
    fifty nightly scans is fifty rows, and that history is the point.
    """

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("scan_id", "finding_ref", name="uq_findings_scan_ref"),
        Index("ix_findings_endpoint", "endpoint_key"),
        Index("ix_findings_class_severity", "vulnerability_class", "severity"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), index=True
    )

    finding_ref: Mapped[str] = mapped_column(String(64))
    endpoint_key: Mapped[str] = mapped_column(String(512))
    method: Mapped[str] = mapped_column(String(16))
    path: Mapped[str] = mapped_column(String(512))

    vulnerability_class: Mapped[VulnClass] = mapped_column(
        _enum_column(VulnClass, "vulnerability_class")
    )
    class_name: Mapped[str] = mapped_column(String(128))
    owasp_api_id: Mapped[str] = mapped_column(String(32))
    cwe: Mapped[str] = mapped_column(String(32))

    severity: Mapped[Severity] = mapped_column(_enum_column(Severity, "severity"))
    confidence: Mapped[Confidence] = mapped_column(
        _enum_column(Confidence, "confidence")
    )

    title: Mapped[str] = mapped_column(Text)
    detection_rule: Mapped[str] = mapped_column(Text)
    rationale: Mapped[str] = mapped_column(Text)
    occurrences: Mapped[int] = mapped_column(Integer, default=0)

    scan: Mapped["Scan"] = relationship(back_populates="findings")
    observations: Mapped[list["Observation"]] = relationship(
        back_populates="finding",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="Observation.sequence",
    )


class Observation(Base):
    """One measured exchange supporting a finding.

    ``sequence`` preserves the order the engine recorded them in. Rows come
    back from PostgreSQL in no guaranteed order, and the first observation is
    the one a reader is shown first in the report, so the ordering is part of
    the evidence rather than a display detail.

    ``evidence_ref`` is a soft reference — the ``ev-00099`` string — not a
    foreign key. A report can be ingested without its evidence log (the log is
    a separate file and ``results/`` is not version-controlled), and a
    foreign key would make the finding unstorable in that case. Step 3.6
    resolves the reference at read time and reports it as missing if the log
    was never loaded.
    """

    __tablename__ = "observations"
    __table_args__ = (
        UniqueConstraint("finding_id", "sequence", name="uq_observations_order"),
        Index("ix_observations_evidence_ref", "evidence_ref"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), index=True
    )
    sequence: Mapped[int] = mapped_column(Integer)

    actor: Mapped[str] = mapped_column(String(64))
    actor_role: Mapped[str] = mapped_column(String(64))
    actor_user_id: Mapped[str] = mapped_column(String(64))

    method: Mapped[str] = mapped_column(String(16))
    url: Mapped[str] = mapped_column(Text)
    status_code: Mapped[int | None] = mapped_column(Integer)

    object_id: Mapped[str | None] = mapped_column(String(128))
    object_owner_id: Mapped[str | None] = mapped_column(String(128))
    control_actor: Mapped[str | None] = mapped_column(String(64))
    control_status: Mapped[int | None] = mapped_column(Integer)

    evidence_ref: Mapped[str] = mapped_column(String(32))
    note: Mapped[str] = mapped_column(Text)

    finding: Mapped["Finding"] = relationship(back_populates="observations")


class EvidenceRecord(Base):
    """One HTTP exchange from the scan's JSON Lines evidence log.

    Stored already-redacted, exactly as Module 2 wrote it: the log redacts
    credentials before they reach disk, and re-deriving the record from a live
    request would reintroduce the secret this schema must never hold.

    The response body is TEXT rather than JSONB because the log stores it as
    the raw string the target returned, truncated past 4096 characters. A
    body that is not valid JSON — an HTML error page, a truncated fragment —
    is still evidence and must survive storage.
    """

    __tablename__ = "evidence"
    __table_args__ = (
        UniqueConstraint("scan_id", "evidence_ref", name="uq_evidence_scan_ref"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), index=True
    )
    evidence_ref: Mapped[str] = mapped_column(String(32))

    logged_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    label: Mapped[str | None] = mapped_column(String(128))
    identity: Mapped[str | None] = mapped_column(String(64))

    request_method: Mapped[str] = mapped_column(String(16))
    request_url: Mapped[str] = mapped_column(Text)
    request_headers: Mapped[dict | None] = mapped_column(JSONB)
    request_body: Mapped[dict | list | str | None] = mapped_column(JSONB)

    response_status: Mapped[int | None] = mapped_column(Integer)
    response_headers: Mapped[dict | None] = mapped_column(JSONB)
    response_body: Mapped[str | None] = mapped_column(Text)
    response_body_length: Mapped[int | None] = mapped_column(Integer)

    elapsed_ms: Mapped[float | None] = mapped_column(Float)
    attempts: Mapped[int | None] = mapped_column(Integer)
    error: Mapped[str | None] = mapped_column(Text)

    scan: Mapped["Scan"] = relationship(back_populates="evidence")


class Evaluation(Base):
    """Accuracy of one scan, scored against the ground-truth manifest.

    Both of Module 2's scorings are kept. ``as_run`` counts every labelled
    endpoint, including ones the scan never probed; ``detection_only`` counts
    just the endpoints actually reached. The gap between them is the cost of
    the safety setting that skipped state-changing probes, and collapsing the
    two would hide it.

    Rates are nullable on purpose. A precision of 0.0 means every finding was
    wrong; an undefined precision means there were no findings to be right or
    wrong about. Storing the second as the first would record a different and
    false claim.
    """

    __tablename__ = "evaluations"
    __table_args__ = (
        UniqueConstraint("scan_id", "manifest_version", name="uq_evaluation_scan"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    evaluation_schema_version: Mapped[str | None] = mapped_column(String(16))
    manifest_version: Mapped[str] = mapped_column(String(16))

    as_run_true_positives: Mapped[int] = mapped_column(Integer, default=0)
    as_run_false_positives: Mapped[int] = mapped_column(Integer, default=0)
    as_run_true_negatives: Mapped[int] = mapped_column(Integer, default=0)
    as_run_false_negatives: Mapped[int] = mapped_column(Integer, default=0)
    as_run_precision: Mapped[float | None] = mapped_column(Float)
    as_run_recall: Mapped[float | None] = mapped_column(Float)
    as_run_f1: Mapped[float | None] = mapped_column(Float)

    detection_only_true_positives: Mapped[int] = mapped_column(Integer, default=0)
    detection_only_false_positives: Mapped[int] = mapped_column(Integer, default=0)
    detection_only_true_negatives: Mapped[int] = mapped_column(Integer, default=0)
    detection_only_false_negatives: Mapped[int] = mapped_column(Integer, default=0)
    detection_only_precision: Mapped[float | None] = mapped_column(Float)
    detection_only_recall: Mapped[float | None] = mapped_column(Float)
    detection_only_f1: Mapped[float | None] = mapped_column(Float)

    endpoints: Mapped[list | None] = mapped_column(JSONB)

    scan: Mapped["Scan"] = relationship(back_populates="evaluations")

class Monitor(Base):
    """A standing instruction to scan one target on a repeating interval.

    This is what makes the project's "near-real-time" claim literal. Until
    now every scan happened because a person ran a command or pressed a
    button; a monitor is the target being watched whether anyone is looking
    or not.

    **One monitor per target.** ``target_id`` is UNIQUE. Two monitors on one
    target would contend for the same single-worker lock from step 3.7 and
    each would spend half its cycles being refused with a conflict — a
    configuration that looks like it doubles coverage and in fact halves it.

    **The schedule lives here, not in the thread.** ``next_run_at`` is a
    column, so a restart resumes the schedule instead of resetting every
    monitor's clock to zero. A scheduler holding its timetable only in memory
    would, on a service that restarts often, scan far more than configured
    and never quite when configured.

    **Failure is backed off, not retried blindly.** A target that is down
    stays down for a while. Re-firing authenticated, potentially
    state-changing traffic at it every cycle is indistinguishable from a
    low-grade attack and fills the database with identical failure rows.
    ``consecutive_failures`` drives the delay that step 3.9b applies.
    """

    __tablename__ = "monitors"
    __table_args__ = (
        UniqueConstraint("target_id", name="uq_monitors_target"),
        Index("ix_monitors_due", "enabled", "next_run_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True
    )

    label: Mapped[str | None] = mapped_column(String(128))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    interval_seconds: Mapped[int] = mapped_column(Integer)
    evaluate: Mapped[bool] = mapped_column(Boolean, default=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    #: The scan produced by the most recent cycle, successful or not. Set to
    #: NULL rather than cascading if that scan is deleted: losing a scan
    #: should not silently delete the monitor that produced it.
    last_scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL")
    )
    last_error: Mapped[str | None] = mapped_column(Text)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)

    target: Mapped["Target"] = relationship()
class AlertDeliveryStatus(StrEnum):
    """Lifecycle of one attempt to deliver one alert."""

    PENDING = "pending"
    SENT = "sent"
    FAILED = "failed"


class AlertRule(Base):
    """A standing instruction to notify someone when a scan finds something.

    The event stream from step 3.10 reaches whoever has the dashboard open.
    This reaches whoever does not. A monitor that finds a critical flaw at
    3am is worth very little if the first person to learn of it is whoever
    opens a browser at nine.

    **Rules are evaluated against stored scans, not against the event bus.**
    An alert asserts that a defect exists -- a fact about the database, which
    can be re-derived, re-checked, and defended weeks later. An alert fired
    from a transient notification could never be explained after the fact,
    because the thing that caused it would be gone.

    **``target_id`` may be NULL**, meaning every target. A deployment
    watching one testbed should not have to restate which one, and a
    deployment watching several should not need a rule per target to say the
    same thing about all of them.
    """

    __tablename__ = "alert_rules"
    __table_args__ = (Index("ix_alert_rules_active", "enabled", "target_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)

    #: NULL means "any target". SET NULL rather than CASCADE on delete: a
    #: rule that survives its target as an all-targets rule is visible and
    #: recoverable; one silently deleted alongside it is neither.
    target_id: Mapped[int | None] = mapped_column(
        ForeignKey("targets.id", ondelete="SET NULL"), index=True
    )

    label: Mapped[str | None] = mapped_column(String(128))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)

    #: Findings below this severity do not alert. Guarded by the same CHECK
    #: as the findings table, so a rule cannot name a severity the detector
    #: is incapable of producing.
    min_severity: Mapped[Severity] = mapped_column(
        _enum_column(Severity, "alert_min_severity"), default=Severity.HIGH
    )

    #: Which transitions are worth a message. A newly appeared defect almost
    #: always is. A fixed one matters to someone tracking remediation and is
    #: noise to everyone else, so it is off by default.
    on_new_finding: Mapped[bool] = mapped_column(Boolean, default=True)
    on_fixed_finding: Mapped[bool] = mapped_column(Boolean, default=False)

    #: A target that has gone unreachable is the failure most likely to pass
    #: unnoticed, because it produces no findings for anyone to look at.
    on_scan_failed: Mapped[bool] = mapped_column(Boolean, default=True)

    #: Where the notification is POSTed. This is an operator-supplied
    #: outbound URL behind an API with no authentication -- defensible only
    #: because the service binds to loopback, and a point for the report's
    #: limitations section.
    webhook_url: Mapped[str] = mapped_column(Text)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    last_triggered_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True)
    )
    last_error: Mapped[str | None] = mapped_column(Text)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)

    target: Mapped["Target | None"] = relationship()


class AlertDelivery(Base):
    """One alert, and what happened when it was sent.

    **This table is the deduplication.** A defect that persists across twenty
    scans is one problem, not twenty, and a rule that messaged on every scan
    would train its reader to ignore it. The tempting fix -- remembering what
    was already sent -- is wrong in a way that only shows up later: the
    memory is lost on restart, so the first scan after every deployment
    re-announces everything as though it were brand new.

    So the suppression lives in the database, as a partial unique index on
    (rule, dedupe key) restricted to rows that are not yet resolved. A second
    attempt to raise a standing alert is refused by PostgreSQL rather than
    checked for by the application, which keeps it correct across a restart
    and correct if two things try at once.

    **``dedupe_key`` is stable across scans by construction.** It is built
    from the scanner's own finding identifier, which Module 2 derives from
    the vulnerability class and the endpoint rather than from a row number:
    the same defect carries the same identifier on every run, so the same
    alert is recognisably the same alert.

    **Resolving re-arms it.** When a later scan shows the finding fixed, its
    delivery row is stamped ``resolved_at`` and stops suppressing. If the
    defect returns it alerts again -- the correct behaviour, and the whole
    reason this is a partial index rather than a plain constraint.
    """

    __tablename__ = "alert_deliveries"
    __table_args__ = (
        Index(
            "uq_alert_deliveries_active",
            "rule_id",
            "dedupe_key",
            unique=True,
            postgresql_where=text("resolved_at IS NULL"),
        ),
        Index("ix_alert_deliveries_scan", "scan_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    rule_id: Mapped[int] = mapped_column(
        ForeignKey("alert_rules.id", ondelete="CASCADE"), index=True
    )

    #: The scan that raised this alert. SET NULL rather than CASCADE: this
    #: row is the audit trail of what was announced to whom, and it should
    #: outlive a scan that someone later pruned.
    scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL")
    )

    dedupe_key: Mapped[str] = mapped_column(String(128))

    #: Which rule condition produced this: new_finding, fixed_finding, or
    #: scan_failed. Recorded so a reader of the table can tell why a message
    #: was sent without re-running the rule against a database that has since
    #: moved on.
    reason: Mapped[str] = mapped_column(String(32))

    status: Mapped[AlertDeliveryStatus] = mapped_column(
        _enum_column(AlertDeliveryStatus, "alert_delivery_status"),
        default=AlertDeliveryStatus.PENDING,
    )
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    response_status: Mapped[int | None] = mapped_column(Integer)
    error: Mapped[str | None] = mapped_column(Text)

    #: The exact body that was POSTed, kept so a delivery can be explained
    #: later without reconstructing it from current data.
    payload: Mapped[dict | None] = mapped_column(JSONB)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    rule: Mapped["AlertRule"] = relationship()
