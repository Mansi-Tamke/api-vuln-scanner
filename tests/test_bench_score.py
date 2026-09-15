"""The scorer's specification, written as tests against the real manifest.

These use the project's actual ground_truth.json rather than a fixture, so a
change to the answer key that would invalidate the published figures fails
here rather than in the results chapter.

The fairness tests matter more than the arithmetic ones. A scorer that
computes precision correctly but decides unfairly what counts as a false
positive produces numbers that are internally consistent and externally
worthless.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from bench.normalize import NormalisedFinding, ToolRun, UnmappedFinding
from bench.score import ScoringError, build_score

REPO_ROOT = Path(__file__).resolve().parents[1]

VULNERABLE_BOLA = "GET /vulnerable/documents/{document_id}"
VULNERABLE_BFLA_USERS = "GET /vulnerable/admin/users"
VULNERABLE_BFLA_DELETE = "DELETE /vulnerable/admin/documents/{document_id}"
SECURE_BOLA = "GET /secure/documents/{document_id}"


@pytest.fixture(scope="module")
def manifest() -> dict:
    return json.loads(
        (REPO_ROOT / "ground_truth.json").read_text(encoding="utf-8")
    )


def finding(
    endpoint_key: str,
    vulnerability_class: str | None = "BOLA",
    native_name: str = "test finding",
) -> NormalisedFinding:
    method, _, template = endpoint_key.partition(" ")
    return NormalisedFinding(
        endpoint_key=endpoint_key,
        method=method,
        path_template=template,
        raw_endpoint=template,
        vulnerability_class=vulnerability_class,
        native_id="T-1",
        native_name=native_name,
        severity="high",
        confidence="high",
        has_evidence=True,
    )


def make_run(
    findings: tuple[NormalisedFinding, ...] = (),
    unmapped: tuple[UnmappedFinding, ...] = (),
    requests_issued: int | None = 120,
) -> ToolRun:
    return ToolRun(
        tool="testtool",
        tool_version="1.0",
        tool_kind="container",
        tool_image="example/testtool:1.0",
        target="testbed",
        target_base_url="http://127.0.0.1:8010",
        invocation="testtool --scan",
        started_at="2026-09-15T10:00:00+00:00",
        finished_at="2026-09-15T10:01:00+00:00",
        duration_seconds=60.0,
        exit_code=0,
        requests_issued=requests_issued,
        findings=findings,
        unmapped=unmapped,
    )


def test_a_perfect_tool_scores_one_across_the_board(manifest) -> None:
    run = make_run(
        (
            finding(VULNERABLE_BOLA, "BOLA"),
            finding(VULNERABLE_BFLA_USERS, "BFLA"),
            finding(VULNERABLE_BFLA_DELETE, "BFLA"),
        )
    )
    score = build_score(run, manifest)["as_run"]
    assert (score["true_positives"], score["false_positives"]) == (3, 0)
    assert (score["true_negatives"], score["false_negatives"]) == (3, 0)
    assert score["precision"] == score["recall"] == score["f1"] == 1.0
    assert score["accuracy"] == 1.0
    assert score["false_positive_rate"] == 0.0


def test_a_silent_tool_has_zero_recall_and_undefined_precision(manifest) -> None:
    # A tool that reports nothing is silent, not correct. Precision is
    # undefined rather than zero: there were no findings to be wrong about.
    score = build_score(make_run(), manifest)["as_run"]
    assert (score["true_positives"], score["false_negatives"]) == (0, 3)
    assert score["recall"] == 0.0
    assert score["precision"] is None
    assert score["f1"] is None


def test_a_finding_on_a_secure_control_is_a_false_positive(manifest) -> None:
    run = make_run(
        (finding(VULNERABLE_BOLA, "BOLA"), finding(SECURE_BOLA, "BOLA"))
    )
    score = build_score(run, manifest)["as_run"]
    assert score["false_positives"] == 1
    assert score["precision"] == 0.5


def test_a_non_authorization_finding_is_not_a_false_positive(manifest) -> None:
    # The decisive fairness test. ZAP reporting a missing security header on
    # a secure endpoint has not claimed an authorization flaw, and counting
    # it as a false positive would rig precision in this project's favour.
    run = make_run(
        (
            finding(VULNERABLE_BOLA, "BOLA"),
            finding(SECURE_BOLA, None, "Content Security Policy Header Not Set"),
        )
    )
    document = build_score(run, manifest)
    assert document["as_run"]["false_positives"] == 0
    assert document["as_run"]["precision"] == 1.0
    assert document["findings_considered"]["other_class"] == 1
    assert len(document["disclosures"]["other_class_findings"]) == 1


def test_an_authorization_finding_off_the_graded_map_is_disclosed(
    manifest,
) -> None:
    # BOLA claimed on /health, which the manifest labels out_of_scope. The
    # manifest's rule does not score it; it must not therefore disappear.
    run = make_run(
        (finding(VULNERABLE_BOLA, "BOLA"), finding("GET /health", "BOLA"))
    )
    document = build_score(run, manifest)
    assert document["as_run"]["false_positives"] == 0
    assert document["findings_considered"]["authorization_off_map"] == 1
    assert len(document["disclosures"]["unscored_authorization_findings"]) == 1


def test_per_class_split_separates_bola_competence_from_bfla(manifest) -> None:
    # A BOLA-only tool and a mediocre-at-everything tool can report the same
    # aggregate F1. The per-class breakdown is what tells them apart.
    run = make_run((finding(VULNERABLE_BOLA, "BOLA"),))
    by_class = build_score(run, manifest)["by_class"]["as_run"]
    assert by_class["BOLA"]["recall"] == 1.0
    assert by_class["BFLA"]["recall"] == 0.0


def test_coverage_is_stamped_as_assumed_when_none_is_reported(manifest) -> None:
    document = build_score(make_run(), manifest)
    assert document["coverage_source"] == "assumed-complete"


def test_reported_coverage_reproduces_the_as_run_versus_detection_gap(
    manifest,
) -> None:
    # This is the Module 2 safe-default result: the destructive endpoint is
    # never probed, so as-run recall is 2/3 while detection-only recall --
    # what the logic achieves on what it was permitted to reach -- is 1.0.
    coverage = {
        "bfla": {
            "untested": [
                {
                    "endpoint_key": VULNERABLE_BFLA_DELETE,
                    "reason": "state-changing method disabled by policy",
                }
            ]
        }
    }
    run = make_run(
        (finding(VULNERABLE_BOLA, "BOLA"), finding(VULNERABLE_BFLA_USERS, "BFLA"))
    )
    document = build_score(run, manifest, coverage=coverage)
    assert document["coverage_source"] == "reported"
    assert document["as_run"]["recall"] == pytest.approx(0.6667, abs=1e-4)
    assert document["as_run"]["f1"] == pytest.approx(0.8, abs=1e-4)
    assert document["detection_only"]["recall"] == 1.0
    assert document["detection_only"]["f1"] == 1.0


def test_efficiency_reports_requests_per_true_positive(manifest) -> None:
    run = make_run((finding(VULNERABLE_BOLA, "BOLA"),), requests_issued=120)
    efficiency = build_score(run, manifest)["efficiency"]
    assert efficiency["requests_per_true_positive"] == 120.0
    assert efficiency["duration_seconds"] == 60.0


def test_unmapped_findings_are_counted_and_disclosed(manifest) -> None:
    unmapped = (
        UnmappedFinding(
            raw_endpoint="http://127.0.0.1:8010/robots.txt",
            method="GET",
            native_id="10095",
            native_name="Backup File Disclosure",
            reason="path not present in the OpenAPI document",
        ),
    )
    document = build_score(make_run(unmapped=unmapped), manifest)
    assert document["findings_considered"]["unmapped_endpoint"] == 1
    assert document["findings_considered"]["total_reported"] == 1
    assert len(document["disclosures"]["unmapped_findings"]) == 1


def test_a_manifest_with_no_graded_endpoints_is_rejected() -> None:
    with pytest.raises(ScoringError):
        build_score(make_run(), {"endpoints": [{"method": "GET", "path": "/x"}]})