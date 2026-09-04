"""Unit tests for the accuracy scorer.

The case that matters most is the untested secure endpoint. It produces no
finding, exactly like an endpoint that was probed and cleared, and scoring it
as a true negative would let the scanner claim credit for work it declined to
do. The rest of these tests are ordinary bookkeeping; that one is the reason
the module exists at all.
"""

from __future__ import annotations

from pathlib import Path

from scanner.evaluate import Scores, build_evaluation, score_endpoints, tally

VULN_GET = "GET /vulnerable/documents/{document_id}"
SECURE_GET = "GET /secure/documents/{document_id}"
VULN_DELETE = "DELETE /vulnerable/admin/documents/{document_id}"
SECURE_DELETE = "DELETE /secure/admin/documents/{document_id}"


def make_manifest() -> dict:
    """A miniature manifest with one graded pair per vulnerability class."""
    return {
        "manifest_version": "1.0",
        "endpoints": [
            {
                "endpoint_id": "vuln_bola_get",
                "method": "GET",
                "path": "/vulnerable/documents/{document_id}",
                "label": "vulnerable",
                "vulnerability_class": "BOLA",
            },
            {
                "endpoint_id": "secure_bola_get",
                "method": "GET",
                "path": "/secure/documents/{document_id}",
                "label": "secure",
                "vulnerability_class": "BOLA",
            },
            {
                "endpoint_id": "vuln_bfla_delete",
                "method": "DELETE",
                "path": "/vulnerable/admin/documents/{document_id}",
                "label": "vulnerable",
                "vulnerability_class": "BFLA",
            },
            {
                "endpoint_id": "secure_bfla_delete",
                "method": "DELETE",
                "path": "/secure/admin/documents/{document_id}",
                "label": "secure",
                "vulnerability_class": "BFLA",
            },
            {
                "endpoint_id": "auth_login",
                "method": "POST",
                "path": "/auth/login",
                "label": "out_of_scope",
            },
        ],
    }


def make_report(
    reported: tuple[str, ...] = (),
    untested: tuple[str, ...] = (),
) -> dict:
    """A report stub carrying only the fields the scorer reads."""
    return {
        "target": "http://127.0.0.1:8010",
        "findings": [{"endpoint": {"key": key}} for key in reported],
        "coverage": {
            "bola": {"untested": []},
            "bfla": {
                "untested": [
                    {"endpoint_key": key, "reason": "state-changing operation"}
                    for key in untested
                ]
            },
        },
    }


def outcomes(manifest: dict, report: dict) -> dict[str, str]:
    return {
        item.endpoint_key: item.outcome
        for item in score_endpoints(manifest, report)
    }


def test_out_of_scope_endpoints_are_not_graded() -> None:
    result = outcomes(make_manifest(), make_report())

    assert "POST /auth/login" not in result
    assert len(result) == 4


def test_reported_vulnerable_endpoint_is_a_true_positive() -> None:
    result = outcomes(make_manifest(), make_report(reported=(VULN_GET,)))

    assert result[VULN_GET] == "TP"


def test_reported_secure_endpoint_is_a_false_positive() -> None:
    result = outcomes(make_manifest(), make_report(reported=(SECURE_GET,)))

    assert result[SECURE_GET] == "FP"


def test_probed_secure_endpoint_without_a_finding_is_a_true_negative() -> None:
    result = outcomes(make_manifest(), make_report())

    assert result[SECURE_GET] == "TN"


def test_probed_vulnerable_endpoint_without_a_finding_is_a_false_negative() -> None:
    result = outcomes(make_manifest(), make_report())

    assert result[VULN_GET] == "FN"


def test_untested_secure_endpoint_is_never_credited_as_a_true_negative() -> None:
    """The decisive case: silence from an unprobed endpoint proves nothing."""
    report = make_report(untested=(VULN_DELETE, SECURE_DELETE))

    result = outcomes(make_manifest(), report)

    assert result[SECURE_DELETE] == "UNSCORED"
    assert result[VULN_DELETE] == "FN"


def test_untested_endpoints_are_excluded_from_detection_only_scores() -> None:
    scores = score_endpoints(
        make_manifest(),
        make_report(reported=(VULN_GET,), untested=(VULN_DELETE, SECURE_DELETE)),
    )

    as_run = tally(scores, tested_only=False)
    detection_only = tally(scores, tested_only=True)

    assert (as_run.true_positives, as_run.false_negatives) == (1, 1)
    assert (detection_only.true_positives, detection_only.false_negatives) == (1, 0)
    assert as_run.recall == 0.5
    assert detection_only.recall == 1.0


def test_rates_are_undefined_rather_than_zero_without_findings() -> None:
    scores = Scores(
        true_positives=0,
        false_positives=0,
        true_negatives=2,
        false_negatives=0,
    )

    assert scores.precision is None
    assert scores.recall is None
    assert scores.f1 is None


def test_evaluation_document_carries_both_score_sets() -> None:
    document = build_evaluation(
        make_manifest(),
        make_report(reported=(VULN_GET,), untested=(VULN_DELETE, SECURE_DELETE)),
        Path("results/report-test.json"),
    )

    assert document["as_run"]["recall"] == 0.5
    assert document["detection_only"]["recall"] == 1.0
    assert len(document["endpoints"]) == 4