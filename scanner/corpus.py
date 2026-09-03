"""Object and function discovery for the scanner engine.

Object-level authorization is a comparison: is the caller the owner? The
scanner cannot make that comparison until it knows which objects exist and
who owns each one, and it must learn both from the target rather than from
an operator-supplied answer key.

Function-level authorization is a different comparison: is the caller's role
permitted to invoke this function? That question needs no object, so
privileged operations are probed separately, once per identity.

Both routines retain their individual probe records. Those records are
exactly the observations the detection engines analyse, so detection needs no
second pass of traffic against the target.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from scanner.auth import Session
from scanner.builder import SAFE_METHODS, BuildError, build_request
from scanner.config import ScannerConfig
from scanner.http_client import HttpClient
from scanner.spec import Inventory, Operation

#: Depth searched inside a response body when looking for an owner field.
MAX_OWNER_SEARCH_DEPTH = 2

#: Placeholder used for path parameters on function probes, where the object
#: identifier is incidental to the question being asked.
FUNCTION_PROBE_ID = "1"


@dataclass(frozen=True)
class ProbeRecord:
    """One identity's attempt to reach one object through one operation."""

    identity: str
    role: str
    caller_user_id: str
    operation_key: str
    method: str
    url: str
    param_name: str
    object_id: str
    status_code: int | None
    owner_id: str | None
    body_length: int
    evidence_id: str

    @property
    def succeeded(self) -> bool:
        """True if the target returned the object rather than refusing."""
        return self.status_code is not None and 200 <= self.status_code < 300


@dataclass(frozen=True)
class FunctionProbe:
    """One identity's attempt to invoke one privileged function."""

    identity: str
    role: str
    caller_user_id: str
    operation_key: str
    method: str
    url: str
    status_code: int | None
    body_length: int
    evidence_id: str
    state_changing: bool

    @property
    def succeeded(self) -> bool:
        return self.status_code is not None and 200 <= self.status_code < 300

    @property
    def refused(self) -> bool:
        """True if the target explicitly denied the caller."""
        return self.status_code in (401, 403)


@dataclass(frozen=True)
class ObservedObject:
    """One object the scanner found, and what the target said about it."""

    param_name: str
    object_id: str
    owner_id: str | None
    accessible_by: tuple[str, ...]
    evidence_id: str

    @property
    def owner_known(self) -> bool:
        return self.owner_id is not None


@dataclass(frozen=True)
class ObjectCorpus:
    """Every object discovered, plus the raw probes that found them."""

    objects: tuple[ObservedObject, ...]
    probes: tuple[ProbeRecord, ...]
    owner_field: str | None
    conflicts: tuple[str, ...]
    operations_probed: tuple[str, ...]
    sample_body_fields: tuple[str, ...]

    @property
    def request_count(self) -> int:
        return len(self.probes)

    def for_param(self, param_name: str) -> tuple[ObservedObject, ...]:
        return tuple(obj for obj in self.objects if obj.param_name == param_name)

    def param_names(self) -> tuple[str, ...]:
        seen: dict[str, None] = {}
        for obj in self.objects:
            seen.setdefault(obj.param_name, None)
        return tuple(seen)

    def not_owned_by(self, user_id: str) -> tuple[ObservedObject, ...]:
        """Objects whose known owner is somebody other than this caller.

        These are the objects a BOLA test must request: an object the caller
        legitimately owns proves nothing when access succeeds.
        """
        return tuple(
            obj
            for obj in self.objects
            if obj.owner_known and obj.owner_id != str(user_id)
        )


@dataclass(frozen=True)
class FunctionCorpus:
    """Every privileged function probed, and every attempt to invoke it."""

    probes: tuple[FunctionProbe, ...]
    operations_probed: tuple[str, ...]
    operations_skipped: tuple[tuple[str, str], ...]

    @property
    def request_count(self) -> int:
        return len(self.probes)

    def for_operation(self, operation_key: str) -> tuple[FunctionProbe, ...]:
        return tuple(
            probe for probe in self.probes if probe.operation_key == operation_key
        )


def _find_owner(payload: Any, fields: tuple[str, ...], depth: int = 0) -> str | None:
    """Search a parsed response body for a field naming the object's owner."""
    if depth > MAX_OWNER_SEARCH_DEPTH or not isinstance(payload, dict):
        return None

    for field in fields:
        value = payload.get(field)
        if isinstance(value, bool):
            continue
        if isinstance(value, (str, int, float)) and str(value).strip():
            return str(value)
        if isinstance(value, dict):
            nested = _find_owner(value, ("id", "user_id"), depth + 1)
            if nested is not None:
                return nested

    for value in payload.values():
        if isinstance(value, dict):
            found = _find_owner(value, fields, depth + 1)
            if found is not None:
                return found
    return None


def _top_level_fields(payload: Any) -> tuple[str, ...]:
    if isinstance(payload, dict):
        return tuple(sorted(str(key) for key in payload))
    return ()


def _probe_operations(inventory: Inventory) -> tuple[Operation, ...]:
    """Operations usable for discovery: authenticated, object-addressing, safe."""
    return tuple(
        operation
        for operation in inventory.operations
        if operation.takes_object_id
        and operation.requires_auth
        and operation.method in SAFE_METHODS
    )


def discover_objects(
    config: ScannerConfig,
    client: HttpClient,
    inventory: Inventory,
    sessions: dict[str, Session],
) -> ObjectCorpus:
    """Probe candidate identifiers as every identity and map object ownership.

    Args:
        config: The loaded scanner configuration.
        client: An evidence-recording HTTP client.
        inventory: The parsed attack surface.
        sessions: Authenticated sessions, keyed by identity name.

    Returns:
        An ObjectCorpus describing every object found and every probe sent.
    """
    operations = _probe_operations(inventory)
    candidates = config.corpus.candidate_ids()
    owner_fields = config.corpus.owner_fields

    probes: list[ProbeRecord] = []
    claims: dict[tuple[str, str], dict[str, set[str]]] = {}
    accessible: dict[tuple[str, str], list[str]] = {}
    first_evidence: dict[tuple[str, str], str] = {}
    owner_field_used: str | None = None
    sample_fields: tuple[str, ...] = ()

    for operation in operations:
        for param in operation.object_id_params:
            for object_id in candidates:
                values = {p.name: object_id for p in operation.path_params}
                try:
                    request = build_request(config.target, operation, values)
                except BuildError:
                    continue

                for session in sessions.values():
                    result = client.request(
                        request.method,
                        request.url,
                        headers=session.headers,
                        label=f"discover:{operation.key}",
                        identity=session.name,
                    )

                    payload = result.json()
                    owner_id: str | None = None
                    if result.reached_target and 200 <= (result.status_code or 0) < 300:
                        owner_id = _find_owner(payload, owner_fields)
                        if not sample_fields:
                            sample_fields = _top_level_fields(payload)
                        if owner_id is not None and owner_field_used is None:
                            for field in owner_fields:
                                if isinstance(payload, dict) and field in payload:
                                    owner_field_used = field
                                    break

                    probe = ProbeRecord(
                        identity=session.name,
                        role=session.role,
                        caller_user_id=session.user_id,
                        operation_key=operation.key,
                        method=request.method,
                        url=request.url,
                        param_name=param.name,
                        object_id=object_id,
                        status_code=result.status_code,
                        owner_id=owner_id,
                        body_length=len(result.body),
                        evidence_id=result.evidence_id,
                    )
                    probes.append(probe)

                    key = (param.name, object_id)
                    if probe.succeeded:
                        accessible.setdefault(key, []).append(session.name)
                        first_evidence.setdefault(key, result.evidence_id)
                    if owner_id is not None:
                        claims.setdefault(key, {}).setdefault(owner_id, set()).add(
                            operation.key
                        )

    objects: list[ObservedObject] = []
    conflicts: list[str] = []

    for key in sorted(set(accessible) | set(claims), key=lambda item: (item[0], item[1])):
        param_name, object_id = key
        owner_claims = claims.get(key, {})

        owner_id: str | None = None
        if len(owner_claims) == 1:
            owner_id = next(iter(owner_claims))
        elif len(owner_claims) > 1:
            # Two operations disagree about who owns this object. Record the
            # disagreement rather than choosing: a wrong owner would silently
            # invert every ownership judgement made about this object.
            detail = ", ".join(
                f"{claimed} (via {', '.join(sorted(ops))})"
                for claimed, ops in sorted(owner_claims.items())
            )
            conflicts.append(f"{param_name}={object_id}: {detail}")

        objects.append(
            ObservedObject(
                param_name=param_name,
                object_id=object_id,
                owner_id=owner_id,
                accessible_by=tuple(sorted(set(accessible.get(key, ())))),
                evidence_id=first_evidence.get(key, "ev-none"),
            )
        )

    return ObjectCorpus(
        objects=tuple(objects),
        probes=tuple(probes),
        owner_field=owner_field_used,
        conflicts=tuple(conflicts),
        operations_probed=tuple(operation.key for operation in operations),
        sample_body_fields=sample_fields,
    )


def discover_functions(
    config: ScannerConfig,
    client: HttpClient,
    inventory: Inventory,
    sessions: dict[str, Session],
    known_object_id: str | None = None,
) -> FunctionCorpus:
    """Invoke each privileged function once per identity.

    State-changing operations are attempted only when the configuration
    explicitly permits it. Sending a destructive request to a system the
    operator has not cleared for it is not a defensible default, so the
    permission is opt-in and every skipped operation is reported by name.

    Args:
        config: The loaded scanner configuration.
        client: An evidence-recording HTTP client.
        inventory: The parsed attack surface.
        sessions: Authenticated sessions, keyed by identity name.
        known_object_id: An identifier observed during object discovery, used
            for privileged operations that address an object.

    Returns:
        A FunctionCorpus of every invocation attempted, and every skip.
    """
    probes: list[FunctionProbe] = []
    probed: list[str] = []
    skipped: list[tuple[str, str]] = []

    for operation in inventory.bfla_candidates:
        state_changing = operation.is_state_changing

        if state_changing and not config.corpus.allow_state_changing:
            skipped.append(
                (
                    operation.key,
                    "state-changing operation; set allow_state_changing = true "
                    "in scanner.toml to test it",
                )
            )
            continue

        values = {
            param.name: (known_object_id or FUNCTION_PROBE_ID)
            for param in operation.path_params
        }
        try:
            request = build_request(config.target, operation, values)
        except BuildError as exc:
            skipped.append((operation.key, str(exc)))
            continue

        probed.append(operation.key)

        for session in sessions.values():
            result = client.request(
                request.method,
                request.url,
                headers=session.headers,
                json_body=request.json_body,
                label=f"function:{operation.key}",
                identity=session.name,
            )
            probes.append(
                FunctionProbe(
                    identity=session.name,
                    role=session.role,
                    caller_user_id=session.user_id,
                    operation_key=operation.key,
                    method=request.method,
                    url=request.url,
                    status_code=result.status_code,
                    body_length=len(result.body),
                    evidence_id=result.evidence_id,
                    state_changing=state_changing,
                )
            )

    return FunctionCorpus(
        probes=tuple(probes),
        operations_probed=tuple(probed),
        operations_skipped=tuple(skipped),
    )