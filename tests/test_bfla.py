"""Unit tests for the BFLA detection engine.

The decisive cases are the negatives. An endpoint that admits only privileged
roles must produce no finding, and an endpoint that refuses unprivileged
callers must be recorded as a verified control rather than passed over in
silence: a correct refusal is evidence that the endpoint was tested and held.
"""

from __future__ import annotations

from scanner.corpus import FunctionCorpus, FunctionProbe
from scanner.engines.bfla import detect
from scanner.findings import Confidence, Severity, VulnClass
from scanner.spec import Inventory, Operation
from tests.test_bola import make_config

VULN_PATH = "/vulnerable/admin/users"
VULN_KEY = f"GET {VULN_PATH}"
DELETE_PATH = "/vulnerable/admin/documents/{document_id}"
DELETE_KEY = f"DELETE {DELETE_PATH}"


def make_inventory() -> Inventory:
    listing = Operation(
        method="GET",
        path=VULN_PATH,
        operation_id="vuln_bfla_list_users",
        summary=None,
        parameters=(),
        requires_auth=True,
        request_body_required=False,
        request_body_schema=None,
        object_id_params=(),
        privilege_signals={"privileged-path-segment": "admin"},
    )
    destroy = Operation(
        method="DELETE",
        path=DELETE_PATH,
        operation_id="vuln_bfla_delete_document",
        summary=None,
        parameters=(),
        requires_auth=True,
        request_body_required=False,
        request_body_schema=None,
        object_id_params=(),
        privilege_signals={
            "privileged-path-segment": "admin",
            "state-changing-method": "DELETE",
        },
    )
    return Inventory(
        title="test", version="0.1.0", base_path="", operations=(listing, destroy)
    )


def make_probe(
    identity: str,
    role: str,
    user_id: str,
    status_code: int,
    operation_key: str = VULN_KEY,
    method: str = "GET",
    evidence_id: str = "ev-00001",
    state_changing: bool = False,
) -> FunctionProbe:
    return FunctionProbe(
        identity=identity,
        role=role,
        caller_user_id=user_id,
        operation_key=operation_key,
        method=method,
        url=f"http://127.0.0.1:8010{VULN_PATH}",
        status_code=status_code,
        body_length=200,
        evidence_id=evidence_id,
        state_changing=state_changing,
    )


def make_corpus(
    probes: tuple[FunctionProbe, ...],
    probed: tuple[str, ...] = (VULN_KEY,),
    skipped: tuple[tuple[str, str], ...] = (),
) -> FunctionCorpus:
    return FunctionCorpus(
        probes=probes, operations_probed=probed, operations_skipped=skipped
    )


def test_unprivileged_success_with_admin_control_is_high_confidence() -> None:
    probes = (
        make_probe("admin", "admin", "1", 200, evidence_id="ev-00001"),
        make_probe("guest", "guest", "4", 200, evidence_id="ev-00002"),
    )

    result = detect(make_config(), make_inventory(), make_corpus(probes))

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.vulnerability_class is VulnClass.BFLA
    assert finding.confidence is Confidence.HIGH
    assert finding.observations[0].control_actor == "admin"


def test_endpoint_refusing_unprivileged_callers_is_a_verified_control() -> None:
    probes = (
        make_probe("admin", "admin", "1", 200, evidence_id="ev-00001"),
        make_probe("alice", "user", "2", 403, evidence_id="ev-00002"),
        make_probe("guest", "guest", "4", 403, evidence_id="ev-00003"),
    )

    result = detect(make_config(), make_inventory(), make_corpus(probes))

    assert result.findings == ()
    assert len(result.verified_controls) == 1
    control = result.verified_controls[0]
    assert control.refused_actors == ("alice", "guest")
    assert control.refusal_statuses == (403, 403)


def test_only_privileged_role_succeeding_produces_no_finding() -> None:
    probes = (make_probe("admin", "admin", "1", 200),)

    result = detect(make_config(), make_inventory(), make_corpus(probes))

    assert result.findings == ()
    assert result.considered == 0


def test_several_unprivileged_roles_merge_into_one_finding() -> None:
    probes = (
        make_probe("admin", "admin", "1", 200, evidence_id="ev-00001"),
        make_probe("alice", "user", "2", 200, evidence_id="ev-00002"),
        make_probe("bob", "user", "3", 200, evidence_id="ev-00003"),
        make_probe("guest", "guest", "4", 200, evidence_id="ev-00004"),
    )

    result = detect(make_config(), make_inventory(), make_corpus(probes))

    assert len(result.findings) == 1
    assert len(result.findings[0].observations) == 3


def test_destructive_function_flaw_is_critical() -> None:
    probes = (
        make_probe(
            "admin", "admin", "1", 200, DELETE_KEY, "DELETE",
            evidence_id="ev-00001", state_changing=True,
        ),
        make_probe(
            "guest", "guest", "4", 200, DELETE_KEY, "DELETE",
            evidence_id="ev-00002", state_changing=True,
        ),
    )

    result = detect(
        make_config(), make_inventory(), make_corpus(probes, probed=(DELETE_KEY,))
    )

    assert len(result.findings) == 1
    assert result.findings[0].severity is Severity.CRITICAL


def test_untested_operations_are_reported_not_hidden() -> None:
    skipped = ((DELETE_KEY, "state-changing operation; not permitted"),)
    probes = (make_probe("admin", "admin", "1", 200),)

    result = detect(
        make_config(), make_inventory(), make_corpus(probes, skipped=skipped)
    )

    assert result.untested == skipped