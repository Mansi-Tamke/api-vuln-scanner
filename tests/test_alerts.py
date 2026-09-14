"""Unit tests for the alerting decision, minus the database.

Rule matching and deduplication need PostgreSQL -- the suppression is a
partial unique index, which is the point of it -- so those belong with the
platform suite in 3.17. What is testable here is the part that decides
whether a finding clears a rule's bar, and the shape of what gets sent.
"""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

from scanner.findings import Severity
from server.alerts import (
    REASON_NEW,
    REASON_SCAN_FAILED,
    failure_payload,
    finding_payload,
    meets_severity,
)


def make_rule(**overrides):
    defaults = dict(id=1, label="local test", min_severity=Severity.HIGH)
    return SimpleNamespace(**{**defaults, **overrides})


def make_scan(**overrides):
    defaults = dict(
        id=19,
        generated_at=datetime(2026, 9, 14, 9, 8, tzinfo=timezone.utc),
        status=SimpleNamespace(value="completed"),
        error=None,
        target=SimpleNamespace(base_url="http://127.0.0.1:8010"),
    )
    return SimpleNamespace(**{**defaults, **overrides})


def make_finding():
    return SimpleNamespace(
        finding_ref="F-BFLA-bf0d8e",
        endpoint_key="DELETE /vulnerable/admin/documents/{document_id}",
        vulnerability_class=SimpleNamespace(value="BFLA"),
        owasp_api_id="API5:2023",
        cwe="CWE-285",
        severity=SimpleNamespace(value="critical"),
        confidence=SimpleNamespace(value="high"),
        title="Broken Function Level Authorization on DELETE ...",
        occurrences=3,
    )


def test_severity_is_compared_by_the_detector_ranking_not_alphabetically() -> None:
    """"critical" sorts before "high" as text, and outranks it as severity."""
    assert meets_severity(Severity.CRITICAL, Severity.HIGH) is True
    assert meets_severity(Severity.HIGH, Severity.HIGH) is True
    assert meets_severity(Severity.MEDIUM, Severity.HIGH) is False
    assert meets_severity(Severity.INFO, Severity.LOW) is False


def test_every_severity_clears_the_lowest_bar() -> None:
    for severity in Severity:
        assert meets_severity(severity, Severity.INFO) is True


def test_finding_payload_carries_the_classification_and_links_back() -> None:
    payload = finding_payload(
        make_rule(), make_scan(), make_finding(), REASON_NEW
    )

    assert payload["alert"] == REASON_NEW
    assert payload["finding"]["ref"] == "F-BFLA-bf0d8e"
    assert payload["finding"]["severity"] == "critical"
    assert payload["finding"]["owasp_api_id"] == "API5:2023"
    assert payload["finding"]["cwe"] == "CWE-285"
    assert payload["links"]["scan"] == "/api/scans/19"


def test_finding_payload_describes_the_defect_without_carrying_evidence() -> None:
    """A webhook body travels further than the API. It links, it does not leak.

    Request bodies, headers and tokens stay in the evidence log behind the
    API; the alert names the defect and says where to look.

    Asserted on the payload's shape rather than by searching its text. The
    word "authorization" appears in the title of every BOLA and BFLA finding
    -- it is the name of the vulnerability class -- so a substring scan would
    flag the thing being reported as though it were a leaked credential.
    """
    payload = finding_payload(
        make_rule(), make_scan(), make_finding(), REASON_NEW
    )

    assert set(payload) == {"alert", "rule", "target", "scan", "finding", "links"}
    assert set(payload["finding"]) == {
        "ref",
        "endpoint",
        "class",
        "owasp_api_id",
        "cwe",
        "severity",
        "confidence",
        "title",
        "occurrences",
    }

    # No container that could carry a credential or a raw exchange.
    for leaky in ("observations", "evidence", "headers", "request", "response"):
        assert leaky not in payload
        assert leaky not in payload["finding"]


def test_failure_payload_reports_why_the_target_could_not_be_reached() -> None:
    scan = make_scan(
        status=SimpleNamespace(value="failed"),
        error="target unreachable: Server disconnected",
    )

    payload = failure_payload(make_rule(), scan)

    assert payload["alert"] == REASON_SCAN_FAILED
    assert payload["scan"]["status"] == "failed"
    assert "unreachable" in payload["scan"]["error"]