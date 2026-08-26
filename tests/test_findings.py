"""Unit tests for the finding model.

The merging rules decide how many findings a scan reports, and the reported
count is the numerator and denominator of precision and recall alike. A quiet
error here would corrupt the final measurement while every command still
appeared to work, so these rules are tested directly.
"""

from __future__ import annotations

import json

import pytest

from scanner.findings import (
    Confidence,
    Finding,
    FindingSet,
    Observation,
    Severity,
    VulnClass,
    make_finding_id,
    severity_for,
)


def make_observation(actor: str = "alice", evidence_id: str = "ev-00001") -> Observation:
    """Build a minimal observation for use in tests."""
    return Observation(
        actor=actor,
        actor_role="user",
        actor_user_id="2",
        method="GET",
        url="http://127.0.0.1:8010/vulnerable/documents/103",
        status_code=200,
        evidence_id=evidence_id,
        note="cross-owner read succeeded",
        object_id="103",
        object_owner_id="3",
    )


def make_finding(
    path: str = "/vulnerable/documents/{document_id}",
    method: str = "GET",
    vuln_class: VulnClass = VulnClass.BOLA,
    state_changing: bool = False,
    confidence: Confidence = Confidence.MEDIUM,
    evidence_id: str = "ev-00001",
) -> Finding:
    """Build a finding for use in tests."""
    return Finding.create(
        method=method,
        path=path,
        vuln_class=vuln_class,
        state_changing=state_changing,
        detection_rule="owner-mismatch",
        rationale="A non-owner received the object.",
        observations=(make_observation(evidence_id=evidence_id),),
        confidence=confidence,
    )


def test_read_flaw_is_high_and_destructive_flaw_is_critical() -> None:
    assert severity_for(VulnClass.BOLA, state_changing=False) is Severity.HIGH
    assert severity_for(VulnClass.BFLA, state_changing=True) is Severity.CRITICAL


def test_finding_id_is_stable_and_distinguishes_endpoints() -> None:
    first = make_finding_id(VulnClass.BOLA, "GET", "/documents/{id}")
    again = make_finding_id(VulnClass.BOLA, "GET", "/documents/{id}")
    other_path = make_finding_id(VulnClass.BOLA, "GET", "/secure/documents/{id}")
    other_class = make_finding_id(VulnClass.BFLA, "GET", "/documents/{id}")

    assert first == again
    assert first != other_path
    assert first != other_class
    assert first.startswith("F-BOLA-")


def test_industry_identifiers_are_attached_by_class() -> None:
    bola = make_finding()
    bfla = make_finding(path="/vulnerable/admin/users", vuln_class=VulnClass.BFLA)

    assert (bola.owasp_api_id, bola.cwe) == ("API1:2023", "CWE-639")
    assert (bfla.owasp_api_id, bfla.cwe) == ("API5:2023", "CWE-285")


def test_same_endpoint_and_class_merges_into_one_finding() -> None:
    findings = FindingSet()
    findings.add(make_finding(evidence_id="ev-00001"))
    findings.add(make_finding(evidence_id="ev-00002"))

    assert len(findings) == 1
    stored = findings.findings()[0]
    assert len(stored.observations) == 2
    assert stored.evidence_ids == ("ev-00001", "ev-00002")


def test_identical_observations_are_not_duplicated() -> None:
    findings = FindingSet()
    findings.add(make_finding(evidence_id="ev-00001"))
    findings.add(make_finding(evidence_id="ev-00001"))

    assert len(findings.findings()[0].observations) == 1


def test_same_endpoint_with_two_classes_stays_separate() -> None:
    findings = FindingSet()
    path = "/vulnerable/admin/documents/{document_id}"
    findings.add(make_finding(path=path, method="DELETE", vuln_class=VulnClass.BOLA))
    findings.add(
        make_finding(
            path=path,
            method="DELETE",
            vuln_class=VulnClass.BFLA,
            state_changing=True,
        )
    )

    assert len(findings) == 2
    assert len(findings.endpoint_keys()) == 1


def test_merge_keeps_the_higher_severity_and_confidence() -> None:
    mild = make_finding(confidence=Confidence.LOW)
    severe = make_finding(confidence=Confidence.HIGH, evidence_id="ev-00002")
    object.__setattr__(severe, "severity", Severity.CRITICAL)

    merged = mild.merged_with(severe)

    assert merged.severity is Severity.CRITICAL
    assert merged.confidence is Confidence.HIGH


def test_merging_different_endpoints_is_rejected() -> None:
    with pytest.raises(ValueError):
        make_finding().merged_with(make_finding(path="/secure/documents/{id}"))


def test_report_is_json_serialisable_and_counts_correctly() -> None:
    findings = FindingSet()
    findings.add(make_finding(evidence_id="ev-00001"))
    findings.add(make_finding(evidence_id="ev-00002"))
    findings.add(
        make_finding(
            path="/vulnerable/admin/users",
            vuln_class=VulnClass.BFLA,
            evidence_id="ev-00003",
        )
    )

    report = findings.to_dict(target="http://127.0.0.1:8010")
    encoded = json.dumps(report)

    assert json.loads(encoded)["schema_version"] == "1.0"
    assert report["summary"]["total_findings"] == 2
    assert report["summary"]["total_observations"] == 3
    assert report["summary"]["by_class"] == {"BOLA": 1, "BFLA": 1}


def test_most_severe_finding_sorts_first() -> None:
    findings = FindingSet()
    findings.add(make_finding())
    findings.add(
        make_finding(
            path="/vulnerable/admin/documents/{document_id}",
            method="DELETE",
            vuln_class=VulnClass.BFLA,
            state_changing=True,
        )
    )

    assert findings.findings()[0].severity is Severity.CRITICAL