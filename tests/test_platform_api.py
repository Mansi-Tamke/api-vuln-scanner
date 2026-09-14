"""Integration tests for the platform API.

These exercise the real application against the real database rather than
mocking either. That is a deliberate trade: they cannot run without
PostgreSQL, and in exchange they check what a unit test cannot -- that the
routes, the ORM mapping, the schemas and the stored data actually agree.

**Read-only by design.** Nothing here creates, edits or deletes a row. A
suite that mutated the same database the dashboard reads would make the two
unreliable for each other, and a failed teardown would leave debris that
looked like real results.

**They skip rather than fail when the database is down.** A skipped test
reports "not checked". A failing one would report "broken", which is a
different and false claim.

The single most important test here is the redaction check: it follows a
finding to its observation, the observation to its evidence reference, and
the evidence to the stored exchange, asserting that no credential survived
the journey. That property is what makes the evidence log safe to store and
to show, and until now nothing verified it automatically.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from server.api.app import app


def _database_reachable() -> bool:
    """True if the platform database answers."""
    try:
        from sqlalchemy import text

        from server.db import get_engine

        with get_engine().connect() as connection:
            connection.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(
    not _database_reachable(),
    reason="platform database unreachable; start it with `docker compose up -d db`",
)


@pytest.fixture(scope="module")
def client() -> TestClient:
    """A client that calls the app in-process.

    Deliberately not used as a context manager: entering one would run the
    application's lifespan and start the monitor scheduler, which would fire
    real scans at the testbed during a test run.
    """
    return TestClient(app)


def test_health_reports_its_dependencies(client: TestClient) -> None:
    """A liveness check that has not checked anything is not a health check."""
    response = client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["database"] == "reachable"
    assert "scheduler" in body
    assert "events" in body


def test_meta_declares_the_schemas_it_can_read(client: TestClient) -> None:
    """The dashboard calls this first so a version mismatch is reported as one."""
    body = client.get("/api/meta").json()

    assert body["service"] == "api-vuln-platform"
    assert body["supported_report_schemas"]
    assert set(body["counts"]) == {
        "targets", "scans", "findings", "evidence", "evaluations",
    }


def test_scans_are_paginated_and_newest_first(client: TestClient) -> None:
    body = client.get("/api/scans?limit=3").json()

    assert len(body["items"]) <= 3
    assert body["total"] >= len(body["items"])

    ids = [scan["id"] for scan in body["items"]]
    assert ids == sorted(ids, reverse=True), "scans must come back newest first"


def test_a_missing_scan_names_what_was_missing(client: TestClient) -> None:
    """An error that does not say what it could not find is a puzzle, not a message."""
    response = client.get("/api/scans/99999999")

    assert response.status_code == 404
    assert "99999999" in response.json()["detail"]


def test_findings_belong_to_the_scan_they_are_filtered_by(client: TestClient) -> None:
    scans = client.get("/api/scans?limit=20").json()["items"]
    completed = next(
        (s for s in scans if s["status"] == "completed" and s["total_findings"] > 0),
        None,
    )
    if completed is None:
        pytest.skip("no completed scan with findings in this database")

    findings = client.get(f"/api/findings?scan_id={completed['id']}").json()["items"]

    assert findings, "a scan reporting findings must return some"
    assert all(f["scan_id"] == completed["id"] for f in findings)


def test_evidence_is_reachable_from_a_finding_and_carries_no_credentials(
    client: TestClient,
) -> None:
    """The traceability chain, walked end to end.

    finding -> observation -> evidence reference -> the stored exchange.
    Every step must resolve, and the exchange must not contain the
    Authorization header the scanner actually sent. Module 2 replaced it at
    capture time; this asserts that it stayed replaced.
    """
    scans = client.get("/api/scans?limit=20").json()["items"]
    completed = next(
        (s for s in scans if s["status"] == "completed" and s["total_findings"] > 0),
        None,
    )
    if completed is None:
        pytest.skip("no completed scan with findings in this database")

    finding_id = client.get(
        f"/api/findings?scan_id={completed['id']}"
    ).json()["items"][0]["id"]

    finding = client.get(f"/api/findings/{finding_id}").json()
    assert finding["observations"], "a finding must carry its supporting exchanges"

    observation = next(
        (o for o in finding["observations"] if o["evidence_available"]), None
    )
    if observation is None:
        pytest.skip("evidence log was not ingested for this scan")

    evidence = client.get(
        f"/api/scans/{completed['id']}/evidence/{observation['evidence_ref']}"
    )
    assert evidence.status_code == 200

    headers = evidence.json()["request_headers"] or {}
    for name, value in headers.items():
        if name.lower() == "authorization":
            assert "Bearer " not in str(value) or "REDACTED" in str(value).upper(), (
                "a real bearer token reached the database; redaction failed"
            )

    body = str(evidence.json().get("request_body") or "")
    assert "password" not in body.lower() or "REDACTED" in body.upper()


def test_summary_admits_when_its_figures_are_stale(client: TestClient) -> None:
    """consecutive_failures is what lets a reader distinguish calm from blind."""
    body = client.get("/api/metrics/summary").json()

    assert "consecutive_failures" in body
    assert body["consecutive_failures"] >= 0
    assert set(body["by_severity"]) <= {"critical", "high", "medium", "low", "info"}


def test_html_report_is_self_contained(client: TestClient) -> None:
    """A report that needs the network to render is not a document."""
    scans = client.get("/api/scans?limit=20").json()["items"]
    completed = next((s for s in scans if s["status"] == "completed"), None)
    if completed is None:
        pytest.skip("no completed scan in this database")

    response = client.get(f"/api/scans/{completed['id']}/report.html")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")

    document = response.text
    assert "<!DOCTYPE html>" in document
    assert completed["target_base_url"] in document
    # No external fetches: nothing to load, nothing to fail offline.
    assert "<link rel=\"stylesheet\"" not in document
    assert "<script" not in document


def test_a_failed_scan_has_no_report_document_and_says_so(client: TestClient) -> None:
    """Silence from a failed scan must not be served as an empty report."""
    scans = client.get("/api/scans?limit=50").json()["items"]
    failed = next((s for s in scans if s["status"] == "failed"), None)
    if failed is None:
        pytest.skip("no failed scan in this database")

    response = client.get(f"/api/scans/{failed['id']}/report.json")

    assert response.status_code == 404
    assert "failed before producing one" in response.json()["detail"]