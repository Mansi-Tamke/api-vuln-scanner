"""Unit tests for the BOLA detection engine.

These tests exercise the decision rule directly, with fabricated probe
records rather than a live target, so that each branch of the oracle can be
checked in isolation. The two cases that matter most are the ones that must
NOT produce a finding: an owner reading its own object, and a non-owner being
refused. Both are correct behaviour, and reporting either would be a false
positive.
"""

from __future__ import annotations

from pathlib import Path

from scanner.config import (
    AuthConfig,
    CorpusConfig,
    DetectionConfig,
    Identity,
    ScanConfig,
    ScannerConfig,
    TargetConfig,
)
from scanner.corpus import ObjectCorpus, ObservedObject, ProbeRecord
from scanner.engines.bola import detect
from scanner.findings import Confidence, VulnClass
from scanner.spec import Inventory, Operation

VULN_PATH = "/vulnerable/documents/{document_id}"
VULN_KEY = f"GET {VULN_PATH}"


def make_config(min_confidence: str = "medium") -> ScannerConfig:
    """Build a configuration with no file behind it."""
    return ScannerConfig(
        source_path=Path("scanner.toml"),
        target=TargetConfig(
            base_url="http://127.0.0.1:8010",
            openapi_path="/openapi.json",
            login_path="/auth/login",
        ),
        auth=AuthConfig(
            username_field="username",
            password_field="password",
            token_field="auto",
            header_name="Authorization",
            header_template="Bearer {token}",
            verify_path="/auth/me",
        ),
        corpus=CorpusConfig(
            numeric_probe_start=100,
            numeric_probe_count=10,
            owner_fields=("owner_id",),
            allow_state_changing=False,
        ),
        detection=DetectionConfig(
            min_confidence=min_confidence,
            require_owner_control=True,
        ),
        scan=ScanConfig(
            request_timeout=10.0,
            delay_between_requests=0.0,
            max_retries=0,
            output_dir=Path("results"),
        ),
        identities=(
            Identity("alice", "alice", "alice123", "user", "2"),
            Identity("bob", "bob", "bob123", "user", "3"),
        ),
    )


def make_inventory() -> Inventory:
    operation = Operation(
        method="GET",
        path=VULN_PATH,
        operation_id="vuln_bola_get_document",
        summary=None,
        parameters=(),
        requires_auth=True,
        request_body_required=False,
        request_body_schema=None,
        object_id_params=(),
    )
    return Inventory(
        title="test", version="0.1.0", base_path="", operations=(operation,)
    )


def make_probe(
    identity: str,
    caller_user_id: str,
    object_id: str,
    status_code: int | None,
    owner_id: str | None,
    body_length: int = 120,
    evidence_id: str = "ev-00001",
) -> ProbeRecord:
    return ProbeRecord(
        identity=identity,
        role="user",
        caller_user_id=caller_user_id,
        operation_key=VULN_KEY,
        method="GET",
        url=f"http://127.0.0.1:8010/vulnerable/documents/{object_id}",
        param_name="document_id",
        object_id=object_id,
        status_code=status_code,
        owner_id=owner_id,
        body_length=body_length,
        evidence_id=evidence_id,
    )


def make_corpus(probes: tuple[ProbeRecord, ...]) -> ObjectCorpus:
    owners: dict[str, str | None] = {}
    for probe in probes:
        if probe.owner_id is not None:
            owners[probe.object_id] = probe.owner_id
        owners.setdefault(probe.object_id, None)

    objects = tuple(
        ObservedObject(
            param_name="document_id",
            object_id=object_id,
            owner_id=owner,
            accessible_by=(),
            evidence_id="ev-00001",
        )
        for object_id, owner in sorted(owners.items())
    )
    return ObjectCorpus(
        objects=objects,
        probes=probes,
        owner_field="owner_id",
        conflicts=(),
        operations_probed=(VULN_KEY,),
        sample_body_fields=(),
    )


def test_non_owner_success_with_owner_control_is_high_confidence() -> None:
    probes = (
        make_probe("bob", "3", "103", 200, "3", evidence_id="ev-00001"),
        make_probe("alice", "2", "103", 200, "3", evidence_id="ev-00002"),
    )

    result = detect(make_config(), make_inventory(), make_corpus(probes))

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.vulnerability_class is VulnClass.BOLA
    assert finding.confidence is Confidence.HIGH
    assert finding.observations[0].control_actor == "bob"


def test_owner_reading_own_object_is_not_a_finding() -> None:
    probes = (make_probe("bob", "3", "103", 200, "3"),)

    result = detect(make_config(), make_inventory(), make_corpus(probes))

    assert result.findings == ()
    assert result.skipped_self_access == 1


def test_refused_non_owner_is_not_a_finding() -> None:
    probes = (
        make_probe("bob", "3", "103", 200, "3", evidence_id="ev-00001"),
        make_probe("alice", "2", "103", 404, None, body_length=22, evidence_id="ev-00002"),
    )

    result = detect(make_config(), make_inventory(), make_corpus(probes))

    assert result.findings == ()


def test_empty_body_success_is_not_an_exposure() -> None:
    probes = (
        make_probe("bob", "3", "103", 200, "3", evidence_id="ev-00001"),
        make_probe("alice", "2", "103", 200, "3", body_length=0, evidence_id="ev-00002"),
    )

    result = detect(make_config(), make_inventory(), make_corpus(probes))

    assert result.findings == ()


def test_unknown_owner_is_low_confidence_and_suppressed_by_default() -> None:
    probes = (make_probe("alice", "2", "999", 200, None, evidence_id="ev-00002"),)

    result = detect(make_config(), make_inventory(), make_corpus(probes))

    assert result.findings == ()
    assert len(result.suppressed) == 1
    assert result.suppressed[0].confidence is Confidence.LOW


def test_lowering_the_threshold_reports_the_low_confidence_candidate() -> None:
    probes = (make_probe("alice", "2", "999", 200, None, evidence_id="ev-00002"),)

    result = detect(make_config(min_confidence="low"), make_inventory(), make_corpus(probes))

    assert len(result.findings) == 1
    assert result.findings[0].confidence is Confidence.LOW
    assert result.suppressed == ()


def test_many_violations_on_one_endpoint_merge_into_one_finding() -> None:
    probes = (
        make_probe("bob", "3", "103", 200, "3", evidence_id="ev-00001"),
        make_probe("alice", "2", "103", 200, "3", evidence_id="ev-00002"),
        make_probe("alice", "2", "104", 200, "3", evidence_id="ev-00003"),
        make_probe("bob", "3", "104", 200, "3", evidence_id="ev-00004"),
    )

    result = detect(make_config(), make_inventory(), make_corpus(probes))

    assert len(result.findings) == 1
    assert len(result.findings[0].observations) == 2