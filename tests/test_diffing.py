"""Unit tests for the scan comparison.

One test here matters more than the rest: a finding that vanished because
the later scan never probed its endpoint must be NOT_TESTED, never FIXED.
Get that wrong and turning on a safety control looks like repairing the
target -- the dashboard reports progress, the alerting stands down, and the
vulnerability is still there.

Scans and findings are stand-ins rather than ORM rows: compare() only reads
attributes, so a database would add setup without adding coverage.
"""

from __future__ import annotations

from types import SimpleNamespace

from scanner.findings import Severity
from server.diffing import Outcome, compare, untested_endpoints

BOLA_REF = "F-BOLA-1d02f1"
BOLA_ENDPOINT = "GET /vulnerable/documents/{document_id}"
BFLA_REF = "F-BFLA-bf0d8e"
BFLA_ENDPOINT = "DELETE /vulnerable/admin/documents/{document_id}"


def make_finding(ref: str, endpoint: str, severity: Severity = Severity.HIGH):
    return SimpleNamespace(
        finding_ref=ref, endpoint_key=endpoint, severity=severity
    )


def make_scan(findings=(), untested=()):
    """A scan stand-in. `untested` is a list of (endpoint_key, reason)."""
    return SimpleNamespace(
        findings=list(findings),
        coverage={
            "bola": {"untested": []},
            "bfla": {
                "untested": [
                    {"endpoint_key": key, "reason": reason}
                    for key, reason in untested
                ]
            },
        },
    )


def outcomes(base, head) -> dict[str, Outcome]:
    return {
        change.finding.finding_ref: change.outcome
        for change in compare(base, head).changes
    }


def test_a_finding_only_in_the_later_scan_is_new() -> None:
    base = make_scan()
    head = make_scan([make_finding(BOLA_REF, BOLA_ENDPOINT)])

    assert outcomes(base, head) == {BOLA_REF: Outcome.NEW}


def test_a_finding_in_both_scans_is_persisting() -> None:
    finding = make_finding(BOLA_REF, BOLA_ENDPOINT)
    base = make_scan([finding])
    head = make_scan([finding])

    assert outcomes(base, head) == {BOLA_REF: Outcome.PERSISTING}


def test_a_severity_change_is_recorded_on_the_persisting_entry() -> None:
    base = make_scan([make_finding(BOLA_REF, BOLA_ENDPOINT, Severity.MEDIUM)])
    head = make_scan([make_finding(BOLA_REF, BOLA_ENDPOINT, Severity.CRITICAL)])

    change = compare(base, head).persisting[0]

    assert change.severity_changed_from == "medium"
    assert change.finding.severity is Severity.CRITICAL


def test_a_finding_gone_from_a_probed_endpoint_is_fixed() -> None:
    base = make_scan([make_finding(BOLA_REF, BOLA_ENDPOINT)])
    head = make_scan()  # probed everything, found nothing

    assert outcomes(base, head) == {BOLA_REF: Outcome.FIXED}


def test_a_finding_gone_from_an_unprobed_endpoint_is_not_tested() -> None:
    """The decisive case. Absence is not evidence when nobody looked."""
    base = make_scan([make_finding(BFLA_REF, BFLA_ENDPOINT, Severity.CRITICAL)])
    head = make_scan(
        untested=[(BFLA_ENDPOINT, "state-changing operation; not permitted")]
    )

    comparison = compare(base, head)

    assert outcomes(base, head) == {BFLA_REF: Outcome.NOT_TESTED}
    assert comparison.fixed == ()
    # The scanner's own words, carried through rather than paraphrased.
    assert "state-changing" in comparison.not_tested[0].reason


def test_both_engine_sections_contribute_untested_endpoints() -> None:
    scan = SimpleNamespace(
        coverage={
            "bola": {"untested": [{"endpoint_key": "GET /a", "reason": "one"}]},
            "bfla": {"untested": [{"endpoint_key": "DELETE /b", "reason": "two"}]},
        }
    )

    assert untested_endpoints(scan) == {"GET /a": "one", "DELETE /b": "two"}


def test_a_scan_with_no_coverage_block_reports_nothing_untested() -> None:
    """An ingested report predating the coverage block must not crash."""
    assert untested_endpoints(SimpleNamespace(coverage=None)) == {}


def test_two_empty_scans_produce_no_changes() -> None:
    assert compare(make_scan(), make_scan()).changes == ()