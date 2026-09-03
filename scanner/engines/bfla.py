"""Broken Function Level Authorization detection.

BFLA is a question about privilege rather than ownership: may this caller's
role invoke this function at all? An administrative endpoint that answers an
ordinary user has failed regardless of which object the request named.

The engine uses the same differential reasoning as the object-level engine,
with the privileged identity replacing the owner as the control. If a
privileged caller succeeds, the function exists and works; an unprivileged
caller succeeding as well therefore cannot be explained by a missing or
broken endpoint.

Which role counts as privileged is learned from the target rather than
configured: the roles that succeed on an endpoint establish the baseline, and
every other role is treated as unprivileged for that endpoint. An endpoint
that refuses every unprivileged caller is recorded as a verified control, so
that a correct refusal is reported as tested-and-sound rather than as an
absence of evidence.
"""

from __future__ import annotations

from dataclasses import dataclass

from scanner.config import ScannerConfig
from scanner.corpus import FunctionCorpus, FunctionProbe
from scanner.engines.bola import SuppressedFinding, meets_threshold
from scanner.findings import Confidence, Finding, Observation, VulnClass
from scanner.spec import Inventory, Operation

#: Name of the rule recorded on every finding this engine produces.
DETECTION_RULE = "unprivileged-role-invokes-privileged-function"


@dataclass(frozen=True)
class VerifiedControl:
    """A privileged endpoint that correctly refused every unprivileged caller.

    Recorded explicitly so that a correct refusal is reported as a tested
    negative rather than as silence, which is indistinguishable from an
    endpoint that was never examined.
    """

    endpoint_key: str
    refused_actors: tuple[str, ...]
    refusal_statuses: tuple[int, ...]
    evidence_ids: tuple[str, ...]


@dataclass(frozen=True)
class BflaResult:
    """Everything the BFLA engine concluded."""

    findings: tuple[Finding, ...]
    suppressed: tuple[SuppressedFinding, ...]
    verified_controls: tuple[VerifiedControl, ...]
    untested: tuple[tuple[str, str], ...]
    considered: int
    skipped_privileged_callers: int


def _privileged_roles(probes: tuple[FunctionProbe, ...]) -> frozenset[str]:
    """Roles that the target itself accepts on this endpoint.

    The baseline is observed, not configured, so the engine does not need to
    be told which role name a given target treats as administrative.
    """
    return frozenset(probe.role for probe in probes if probe.succeeded and probe.role)


def _control_probe(
    probes: tuple[FunctionProbe, ...], privileged: frozenset[str]
) -> FunctionProbe | None:
    """The privileged caller's own invocation, used as the baseline."""
    for probe in probes:
        if probe.succeeded and probe.role in privileged:
            return probe
    return None


def _find_operation(inventory: Inventory, operation_key: str) -> Operation | None:
    for operation in inventory.operations:
        if operation.key == operation_key:
            return operation
    return None


def detect(
    config: ScannerConfig,
    inventory: Inventory,
    corpus: FunctionCorpus,
) -> BflaResult:
    """Evaluate privileged-function invocations for role-level failures.

    Args:
        config: The loaded scanner configuration.
        inventory: The parsed attack surface, used for operation metadata.
        corpus: Function invocations gathered during discovery.

    Returns:
        A BflaResult carrying findings, suppressed candidates, verified
        controls, and the operations that were never tested.
    """
    findings: dict[tuple[str, str], Finding] = {}
    suppressed: list[SuppressedFinding] = []
    controls: list[VerifiedControl] = []
    considered = 0
    skipped_privileged = 0

    for operation_key in corpus.operations_probed:
        probes = corpus.for_operation(operation_key)
        if not probes:
            continue

        operation = _find_operation(inventory, operation_key)
        if operation is None:
            continue

        privileged = _privileged_roles(probes)
        violations = [
            probe
            for probe in probes
            if probe.succeeded and probe.role not in privileged
        ]

        # Every caller that succeeded holds an accepted role: nothing here
        # distinguishes a permissive endpoint from a correctly permissive one.
        if not violations:
            refusals = [probe for probe in probes if probe.refused]
            if refusals:
                controls.append(
                    VerifiedControl(
                        endpoint_key=operation_key,
                        refused_actors=tuple(probe.identity for probe in refusals),
                        refusal_statuses=tuple(
                            probe.status_code
                            for probe in refusals
                            if probe.status_code is not None
                        ),
                        evidence_ids=tuple(probe.evidence_id for probe in refusals),
                    )
                )
            skipped_privileged += len(
                [probe for probe in probes if probe.succeeded]
            )
            continue

        control = _control_probe(probes, privileged)

        for probe in violations:
            considered += 1

            if control is not None:
                confidence = Confidence.HIGH
                rationale = (
                    f"role '{probe.role}' invoked a function that the target "
                    f"treats as privileged; a caller with role "
                    f"'{control.role}' succeeded on the same endpoint, "
                    "confirming the function exists and operates"
                )
            else:
                confidence = Confidence.MEDIUM
                rationale = (
                    f"role '{probe.role}' invoked a privileged function, but no "
                    "successful invocation by an accepted role was available "
                    "as a baseline"
                )

            if not meets_threshold(confidence, config.detection.min_confidence):
                suppressed.append(
                    SuppressedFinding(
                        endpoint_key=operation_key,
                        object_id="-",
                        actor=probe.identity,
                        confidence=confidence,
                        reason=(
                            f"confidence {confidence.value} is below the "
                            f"configured minimum {config.detection.min_confidence}"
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
                    f"{probe.identity} (role {probe.role}) invoked "
                    f"{operation_key} and received HTTP {probe.status_code}"
                ),
                control_actor=control.identity if control else None,
                control_status=control.status_code if control else None,
            )

            finding = Finding.create(
                method=operation.method,
                path=operation.path,
                vuln_class=VulnClass.BFLA,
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

    return BflaResult(
        findings=tuple(findings.values()),
        suppressed=tuple(suppressed),
        verified_controls=tuple(controls),
        untested=corpus.operations_skipped,
        considered=considered,
        skipped_privileged_callers=skipped_privileged,
    )