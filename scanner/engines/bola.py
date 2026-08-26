"""Broken Object Level Authorization detection.

BOLA is a comparison, not a status code: the defect exists when a caller who
does not own an object receives that object anyway. Both halves are required.
A successful request by an owner is correct behaviour, and reporting it would
be a false positive; a refused request by a non-owner is correct behaviour,
and reporting it would be a false positive too.

The engine therefore evaluates pairs. The object's owner supplies a control
request: if the owner receives the object, then the object exists and the
endpoint functions, which eliminates the two innocent explanations for a
non-owner also receiving it. Where no control is available the finding is
still reported, at lower confidence, because the alternative explanations
have not been ruled out.

A target that answers 404 rather than 403 on an ownership mismatch is
handled naturally by this design: the engine never treats a refusal code as
meaningful in itself, so a deliberately ambiguous refusal is simply not
evidence of a defect.
"""

from __future__ import annotations

from dataclasses import dataclass

from scanner.config import ScannerConfig
from scanner.corpus import ObjectCorpus, ProbeRecord
from scanner.findings import (
    CONFIDENCE_ORDER,
    Confidence,
    Finding,
    Observation,
    VulnClass,
)
from scanner.spec import Inventory, Operation

#: Name of the rule recorded on every finding this engine produces.
DETECTION_RULE = "cross-owner-object-access"


@dataclass(frozen=True)
class SuppressedFinding:
    """A candidate that did not meet the reporting threshold.

    Recorded rather than discarded: an unreported candidate is a potential
    false negative, and the cost of the threshold should be visible.
    """

    endpoint_key: str
    object_id: str
    actor: str
    confidence: Confidence
    reason: str


@dataclass(frozen=True)
class BolaResult:
    """Everything the BOLA engine concluded."""

    findings: tuple[Finding, ...]
    suppressed: tuple[SuppressedFinding, ...]
    considered: int
    skipped_self_access: int


def meets_threshold(confidence: Confidence, minimum: str) -> bool:
    """True if a confidence level reaches the configured reporting threshold."""
    required = CONFIDENCE_ORDER[Confidence(minimum)]
    return CONFIDENCE_ORDER[confidence] >= required


def _control_probe(
    probes: tuple[ProbeRecord, ...],
    operation_key: str,
    object_id: str,
    owner_id: str,
) -> ProbeRecord | None:
    """Find the owner's own request for this object through this operation.

    The owner's result is the baseline the non-owner's result is judged
    against.
    """
    for probe in probes:
        if (
            probe.operation_key == operation_key
            and probe.object_id == object_id
            and probe.caller_user_id == str(owner_id)
        ):
            return probe
    return None


def _rate_confidence(
    owner_known: bool, control: ProbeRecord | None, require_control: bool
) -> tuple[Confidence, str]:
    """Grade how completely the evidence rules out innocent explanations."""
    if not owner_known:
        return (
            Confidence.LOW,
            "the object was returned to a caller whose ownership could not be "
            "established, so a legitimate access has not been ruled out",
        )

    if control is not None and control.succeeded:
        return (
            Confidence.HIGH,
            "the owner's own request succeeded, confirming the object exists "
            "and the endpoint functions, so neither a missing object nor a "
            "broken endpoint explains the non-owner's success",
        )

    if require_control:
        return (
            Confidence.MEDIUM,
            "the caller is not the recorded owner and received the object, but "
            "no successful control request by the owner was available to "
            "confirm the object's existence independently",
        )

    return (
        Confidence.MEDIUM,
        "the caller is not the recorded owner and received the object",
    )


def _find_operation(inventory: Inventory, operation_key: str) -> Operation | None:
    for operation in inventory.operations:
        if operation.key == operation_key:
            return operation
    return None


def detect(
    config: ScannerConfig,
    inventory: Inventory,
    corpus: ObjectCorpus,
) -> BolaResult:
    """Evaluate the object corpus for object-level authorization failures.

    Args:
        config: The loaded scanner configuration.
        inventory: The parsed attack surface, used for operation metadata.
        corpus: Objects and probes gathered during discovery.

    Returns:
        A BolaResult carrying reportable findings and suppressed candidates.
    """
    owners = {obj.object_id: obj.owner_id for obj in corpus.objects}
    findings: dict[tuple[str, str], Finding] = {}
    suppressed: list[SuppressedFinding] = []
    considered = 0
    skipped_self = 0

    for probe in corpus.probes:
        if not probe.succeeded:
            continue

        # An empty body is not an exposure of data, whatever the status code.
        if probe.body_length <= 0:
            continue

        owner_id = probe.owner_id or owners.get(probe.object_id)

        # A caller reading an object it owns is correct behaviour, not a flaw.
        if owner_id is not None and str(owner_id) == str(probe.caller_user_id):
            skipped_self += 1
            continue

        considered += 1

        operation = _find_operation(inventory, probe.operation_key)
        if operation is None:
            continue

        control = (
            _control_probe(
                corpus.probes, probe.operation_key, probe.object_id, owner_id
            )
            if owner_id is not None
            else None
        )

        confidence, rationale = _rate_confidence(
            owner_known=owner_id is not None,
            control=control,
            require_control=config.detection.require_owner_control,
        )

        if not meets_threshold(confidence, config.detection.min_confidence):
            suppressed.append(
                SuppressedFinding(
                    endpoint_key=probe.operation_key,
                    object_id=probe.object_id,
                    actor=probe.identity,
                    confidence=confidence,
                    reason=(
                        f"confidence {confidence.value} is below the configured "
                        f"minimum {config.detection.min_confidence}"
                    ),
                )
            )
            continue

        observation = Observation(
            actor=probe.identity,
            actor_role=probe.role,
            actor_user_id=probe.caller_user_id,
            method=probe.method,
            url=probe.url,
            status_code=probe.status_code,
            evidence_id=probe.evidence_id,
            note=(
                f"{probe.identity} (user {probe.caller_user_id}) received object "
                f"{probe.object_id} owned by user {owner_id or 'unknown'}"
            ),
            object_id=probe.object_id,
            object_owner_id=str(owner_id) if owner_id is not None else None,
            control_actor=control.identity if control else None,
            control_status=control.status_code if control else None,
        )

        finding = Finding.create(
            method=operation.method,
            path=operation.path,
            vuln_class=VulnClass.BOLA,
            state_changing=operation.is_state_changing,
            detection_rule=DETECTION_RULE,
            rationale=rationale,
            observations=(observation,),
            confidence=confidence,
        )

        existing = findings.get(finding.dedupe_key)
        findings[finding.dedupe_key] = (
            existing.merged_with(finding) if existing else finding
        )

    return BolaResult(
        findings=tuple(findings.values()),
        suppressed=tuple(suppressed),
        considered=considered,
        skipped_self_access=skipped_self,
    )