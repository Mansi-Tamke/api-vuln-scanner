"""Finding model for the scanner engine.

A finding is a claim about an endpoint; an observation is the proof that
supports it. Keeping the two separate matters for measurement: a single
broken endpoint yields many successful cross-user requests, and reporting
each as its own flaw would inflate the count far beyond the number of
defects that actually exist.

Findings are therefore deduplicated by endpoint and vulnerability class, with
every supporting observation retained inside the finding. Each observation
carries the evidence identifier of the exchange that produced it, so a report
can be traced back through the evidence log to the raw HTTP request.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

#: Version of the report structure produced by this module.
SCHEMA_VERSION = "1.0"


class Severity(StrEnum):
    """How serious a confirmed flaw is."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


#: Ranking used when merging findings. Higher wins.
SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class Confidence(StrEnum):
    """How certain the scanner is that the flaw is real."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


#: Ranking used when merging findings. Higher wins.
CONFIDENCE_ORDER: dict[Confidence, int] = {
    Confidence.HIGH: 3,
    Confidence.MEDIUM: 2,
    Confidence.LOW: 1,
}


class VulnClass(StrEnum):
    """The authorization failure classes this scanner detects."""

    BOLA = "BOLA"
    BFLA = "BFLA"


#: Industry identifiers attached automatically, so that no finding carries a
#: hand-typed classification that could drift from the rest of the report.
CLASS_METADATA: dict[VulnClass, dict[str, str]] = {
    VulnClass.BOLA: {
        "name": "Broken Object Level Authorization",
        "owasp_api_id": "API1:2023",
        "cwe": "CWE-639",
    },
    VulnClass.BFLA: {
        "name": "Broken Function Level Authorization",
        "owasp_api_id": "API5:2023",
        "cwe": "CWE-285",
    },
}


def severity_for(vuln_class: VulnClass, state_changing: bool) -> Severity:
    """Assign severity by stated policy rather than case-by-case judgement.

    A broken read exposes data. A broken write or delete additionally destroys
    or alters it, and is unrecoverable without a backup, so a state-changing
    operation rates one level higher than the same flaw on a read.

    Args:
        vuln_class: The class of authorization failure.
        state_changing: True for methods that alter server state.

    Returns:
        The severity to record.
    """
    if state_changing:
        return Severity.CRITICAL
    return Severity.HIGH


def make_finding_id(vuln_class: VulnClass, method: str, path: str) -> str:
    """Build a stable identifier for a finding.

    The identifier is derived from the finding's own content, so the same
    defect carries the same identifier on every run and two reports can be
    compared directly. Sequential numbering would renumber every finding
    whenever one was added or removed.
    """
    material = f"{vuln_class.value}|{method.upper()} {path}".encode("utf-8")
    digest = hashlib.sha256(material).hexdigest()[:6]
    return f"F-{vuln_class.value}-{digest}"


@dataclass(frozen=True)
class Observation:
    """One measured exchange that supports a finding.

    Attributes:
        actor: Identity name that made the request.
        actor_role: Role the target reported for that identity.
        actor_user_id: Identifier the target reported for that identity.
        method: HTTP verb sent.
        url: Absolute URL requested.
        status_code: Status returned, or None if the target never answered.
        object_id: Identifier of the object addressed, if any.
        object_owner_id: Owner the target reported for that object, if known.
        control_actor: Identity used as the comparison baseline, if any.
        control_status: Status that comparison baseline received, if any.
        evidence_id: Reference into the evidence log for this exchange.
        note: Short human-readable description of what was shown.
    """

    actor: str
    actor_role: str
    actor_user_id: str
    method: str
    url: str
    status_code: int | None
    evidence_id: str
    note: str
    object_id: str | None = None
    object_owner_id: str | None = None
    control_actor: str | None = None
    control_status: int | None = None


@dataclass(frozen=True)
class Finding:
    """One authorization defect attributed to one endpoint."""

    finding_id: str
    endpoint_key: str
    method: str
    path: str
    vulnerability_class: VulnClass
    severity: Severity
    confidence: Confidence
    title: str
    detection_rule: str
    rationale: str
    observations: tuple[Observation, ...]

    @classmethod
    def create(
        cls,
        *,
        method: str,
        path: str,
        vuln_class: VulnClass,
        state_changing: bool,
        detection_rule: str,
        rationale: str,
        observations: tuple[Observation, ...],
        confidence: Confidence = Confidence.MEDIUM,
        title: str | None = None,
    ) -> "Finding":
        """Build a finding, deriving its identifier, severity, and title."""
        method = method.upper()
        metadata = CLASS_METADATA[vuln_class]
        return cls(
            finding_id=make_finding_id(vuln_class, method, path),
            endpoint_key=f"{method} {path}",
            method=method,
            path=path,
            vulnerability_class=vuln_class,
            severity=severity_for(vuln_class, state_changing),
            confidence=confidence,
            title=title or f"{metadata['name']} on {method} {path}",
            detection_rule=detection_rule,
            rationale=rationale,
            observations=observations,
        )

    @property
    def dedupe_key(self) -> tuple[str, str]:
        """Identity for merging: one finding per endpoint per class."""
        return (self.endpoint_key, self.vulnerability_class.value)

    @property
    def owasp_api_id(self) -> str:
        return CLASS_METADATA[self.vulnerability_class]["owasp_api_id"]

    @property
    def cwe(self) -> str:
        return CLASS_METADATA[self.vulnerability_class]["cwe"]

    @property
    def class_name(self) -> str:
        return CLASS_METADATA[self.vulnerability_class]["name"]

    @property
    def evidence_ids(self) -> tuple[str, ...]:
        """Every evidence reference this finding rests on, in first-seen order."""
        seen: dict[str, None] = {}
        for observation in self.observations:
            seen.setdefault(observation.evidence_id, None)
        return tuple(seen)

    def merged_with(self, other: "Finding") -> "Finding":
        """Combine two findings about the same endpoint and class.

        Severity and confidence take the higher of the two: a defect seen once
        at critical severity is critical, however many milder observations
        accompany it.

        Raises:
            ValueError: if the two findings describe different defects.
        """
        if self.dedupe_key != other.dedupe_key:
            raise ValueError(
                f"cannot merge {self.dedupe_key} with {other.dedupe_key}"
            )

        severity = max(
            (self.severity, other.severity), key=lambda value: SEVERITY_ORDER[value]
        )
        confidence = max(
            (self.confidence, other.confidence),
            key=lambda value: CONFIDENCE_ORDER[value],
        )

        combined = list(self.observations)
        for observation in other.observations:
            if observation not in combined:
                combined.append(observation)

        rules = [self.detection_rule]
        if other.detection_rule not in rules:
            rules.append(other.detection_rule)

        return replace(
            self,
            severity=severity,
            confidence=confidence,
            detection_rule="+".join(rules),
            observations=tuple(combined),
        )

    def to_dict(self) -> dict[str, Any]:
        """Render as a JSON-serialisable dictionary."""
        return {
            "finding_id": self.finding_id,
            "endpoint": {
                "key": self.endpoint_key,
                "method": self.method,
                "path": self.path,
            },
            "vulnerability_class": self.vulnerability_class.value,
            "class_name": self.class_name,
            "owasp_api_id": self.owasp_api_id,
            "cwe": self.cwe,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "title": self.title,
            "detection_rule": self.detection_rule,
            "rationale": self.rationale,
            "occurrences": len(self.observations),
            "evidence_ids": list(self.evidence_ids),
            "observations": [asdict(item) for item in self.observations],
        }


class FindingSet:
    """A deduplicated collection of findings.

    Adding a finding that matches an existing endpoint and class merges into
    it rather than appending, so the reported count stays equal to the number
    of defective endpoints rather than the number of successful probes.
    """

    def __init__(self) -> None:
        self._items: dict[tuple[str, str], Finding] = {}

    def add(self, finding: Finding) -> Finding:
        """Add or merge a finding. Returns the stored version."""
        existing = self._items.get(finding.dedupe_key)
        merged = existing.merged_with(finding) if existing else finding
        self._items[finding.dedupe_key] = merged
        return merged

    def extend(self, findings: tuple[Finding, ...]) -> None:
        for finding in findings:
            self.add(finding)

    def findings(self) -> tuple[Finding, ...]:
        """All findings, most severe first, then by endpoint for stability."""
        return tuple(
            sorted(
                self._items.values(),
                key=lambda item: (
                    -SEVERITY_ORDER[item.severity],
                    item.endpoint_key,
                    item.vulnerability_class.value,
                ),
            )
        )

    def by_class(self, vuln_class: VulnClass) -> tuple[Finding, ...]:
        return tuple(
            item
            for item in self.findings()
            if item.vulnerability_class is vuln_class
        )

    def endpoint_keys(self) -> tuple[str, ...]:
        """Distinct endpoints carrying at least one finding."""
        seen: dict[str, None] = {}
        for finding in self.findings():
            seen.setdefault(finding.endpoint_key, None)
        return tuple(seen)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {severity.value: 0 for severity in Severity}
        for finding in self._items.values():
            counts[finding.severity.value] += 1
        return counts

    def counts_by_class(self) -> dict[str, int]:
        counts = {vuln_class.value: 0 for vuln_class in VulnClass}
        for finding in self._items.values():
            counts[finding.vulnerability_class.value] += 1
        return counts

    def __len__(self) -> int:
        return len(self._items)

    def to_dict(self, target: str, evidence_log: str | None = None) -> dict[str, Any]:
        """Render the whole set as a JSON-serialisable report body."""
        findings = self.findings()
        return {
            "schema_version": SCHEMA_VERSION,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "target": target,
            "evidence_log": evidence_log,
            "summary": {
                "total_findings": len(findings),
                "affected_endpoints": len(self.endpoint_keys()),
                "total_observations": sum(
                    len(finding.observations) for finding in findings
                ),
                "by_class": self.counts_by_class(),
                "by_severity": self.counts_by_severity(),
            },
            "findings": [finding.to_dict() for finding in findings],
        }