"""OpenAPI specification parsing for the scanner engine.

The scanner discovers its own attack surface rather than being told what to
test: it fetches the target's OpenAPI document and converts it into an
inventory of operations, each annotated with the information the detection
engines need.

Two annotations drive the detection engines, and they are deliberately
independent:

* Does the operation name a specific object? Broken Object Level
  Authorization can only occur where a request addresses one object.
* Does the operation declare itself privileged? Broken Function Level
  Authorization occurs where a privileged function accepts an unprivileged
  caller.

An operation may satisfy both, and many do: DELETE /admin/documents/{id}
names an object and is an administrative function. Where both apply, the
privileged-function classification takes precedence, because an
administrative endpoint reachable by a non-administrator is a function-level
failure whichever object it happens to name.

Limitations, stated deliberately: an operation absent from the specification
is invisible to this scanner, and privilege is inferred from naming
convention, so an administrative endpoint without a conventional path
segment will not be recognised as one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

#: HTTP methods that may appear as operations under a path item.
HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")

#: Placeholders in an OpenAPI path template, e.g. {document_id}.
PATH_PARAM_PATTERN = re.compile(r"\{([^}/]+)\}")

#: Parameter names that identify a specific object, matched case-insensitively.
OBJECT_ID_EXACT_NAMES = frozenset({"id", "uuid", "guid", "key", "slug"})

#: Suffixes that mark a parameter as an object identifier, e.g. document_id.
OBJECT_ID_SUFFIXES = ("_id", "_uuid", "_guid", "id")

#: Path segments that declare an operation privileged by convention.
PRIVILEGED_PATH_SEGMENTS = frozenset(
    {
        "admin",
        "admins",
        "administration",
        "administrator",
        "internal",
        "management",
        "manage",
        "moderator",
        "root",
        "superuser",
        "sudo",
        "system",
    }
)

#: Methods that alter server state. Recorded as an impact modifier only: a
#: state-changing method is not by itself evidence of a privileged function.
STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

#: Maximum depth followed when resolving chained $ref pointers.
MAX_REF_DEPTH = 10


class SpecError(Exception):
    """Raised when the OpenAPI document cannot be parsed."""


@dataclass(frozen=True)
class Parameter:
    """One documented input to an operation."""

    name: str
    location: str
    required: bool
    schema_type: str | None
    example: Any | None

    @property
    def is_path_param(self) -> bool:
        return self.location == "path"


@dataclass(frozen=True)
class Operation:
    """One (method, path) pair from the specification.

    Attributes:
        method: Upper-case HTTP verb.
        path: Path template as written in the spec, e.g. /documents/{id}.
        operation_id: The spec's own identifier, if it provides one.
        summary: Human-readable description, if provided.
        parameters: Every documented parameter.
        requires_auth: True if the spec declares a security requirement.
        request_body_required: True if a request body must be sent.
        request_body_schema: Resolved schema for the JSON request body.
        object_id_params: Path parameters judged to name a specific object.
        id_heuristics: Which rule matched each object-ID parameter.
        privilege_signals: Which rule suggested this is a privileged
            function, and the evidence that triggered it.
    """

    method: str
    path: str
    operation_id: str | None
    summary: str | None
    parameters: tuple[Parameter, ...]
    requires_auth: bool
    request_body_required: bool
    request_body_schema: dict[str, Any] | None
    object_id_params: tuple[Parameter, ...]
    id_heuristics: dict[str, str] = field(default_factory=dict)
    privilege_signals: dict[str, str] = field(default_factory=dict)

    @property
    def key(self) -> str:
        """Stable identifier for this operation, e.g. 'GET /documents/{id}'."""
        return f"{self.method} {self.path}"

    @property
    def takes_object_id(self) -> bool:
        """True if this operation addresses a specific object."""
        return bool(self.object_id_params)

    @property
    def is_privileged(self) -> bool:
        """True if the path declares this a privileged function."""
        return "privileged-path-segment" in self.privilege_signals

    @property
    def is_state_changing(self) -> bool:
        """True for methods that alter server state."""
        return self.method in STATE_CHANGING_METHODS

    @property
    def bola_candidate(self) -> bool:
        """True if this operation should be tested for object-level flaws.

        Authentication is required: where the specification demands no
        credentials there is no authorization decision to break, and any
        exposure is a missing-authentication issue rather than a BOLA.
        """
        return self.requires_auth and self.takes_object_id

    @property
    def bfla_candidate(self) -> bool:
        """True if this operation should be tested for function-level flaws."""
        return self.requires_auth and self.is_privileged

    @property
    def primary_class(self) -> str:
        """The single label to attribute a finding on this operation to.

        Where an operation is both, BFLA wins: a privileged endpoint
        reachable by an unprivileged caller has failed at the function level
        whichever object it names.
        """
        if self.bfla_candidate:
            return "BFLA"
        if self.bola_candidate:
            return "BOLA"
        return "none"

    @property
    def excluded_reason(self) -> str | None:
        """Why this operation will not be tested, or None if it will be.

        Exclusions are reported rather than applied silently: every operation
        the scanner declines to test is a guaranteed false negative, and that
        cost should be visible.
        """
        if not self.requires_auth:
            return "specification declares no authentication requirement"
        if not self.takes_object_id and not self.is_privileged:
            return "names no object and declares no privileged function"
        return None

    @property
    def path_params(self) -> tuple[Parameter, ...]:
        return tuple(param for param in self.parameters if param.is_path_param)


@dataclass(frozen=True)
class Inventory:
    """Every operation discovered in the specification."""

    title: str
    version: str
    base_path: str
    operations: tuple[Operation, ...]

    @property
    def bola_candidates(self) -> tuple[Operation, ...]:
        return tuple(op for op in self.operations if op.bola_candidate)

    @property
    def bfla_candidates(self) -> tuple[Operation, ...]:
        return tuple(op for op in self.operations if op.bfla_candidate)

    @property
    def dual_candidates(self) -> tuple[Operation, ...]:
        """Operations that qualify for both engines."""
        return tuple(
            op for op in self.operations if op.bola_candidate and op.bfla_candidate
        )

    @property
    def excluded(self) -> tuple[Operation, ...]:
        """Operations no engine will test, each carrying its reason."""
        return tuple(op for op in self.operations if op.excluded_reason is not None)

    def paths(self) -> tuple[str, ...]:
        """Unique path templates, in order of first appearance."""
        seen: dict[str, None] = {}
        for operation in self.operations:
            seen.setdefault(operation.path, None)
        return tuple(seen)


def _resolve_ref(node: Any, document: dict[str, Any], depth: int = 0) -> Any:
    """Follow a $ref pointer to the object it names.

    Args:
        node: A spec node that may be a {"$ref": "#/..."} pointer.
        document: The complete specification, for resolving local pointers.
        depth: Current recursion depth, used to stop reference cycles.

    Returns:
        The referenced node, or the original node if it is not a reference.
    """
    if not isinstance(node, dict) or "$ref" not in node:
        return node
    if depth >= MAX_REF_DEPTH:
        # A self-referential or deeply chained schema. Stop rather than loop.
        return {}

    ref = node["$ref"]
    if not isinstance(ref, str) or not ref.startswith("#/"):
        # External documents are not fetched: only local pointers are followed.
        return {}

    target: Any = document
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(target, dict) or part not in target:
            return {}
        target = target[part]

    return _resolve_ref(target, document, depth + 1)


def classify_object_id(name: str, location: str) -> str | None:
    """Decide whether a parameter names a specific object.

    Only path parameters are considered: a query parameter such as ?limit=10
    filters a collection, whereas a path segment addresses one object.

    Args:
        name: Parameter name as documented.
        location: Where the parameter appears ("path", "query", ...).

    Returns:
        The name of the heuristic that matched, or None if none did.
    """
    if location != "path":
        return None

    lowered = name.lower()
    if lowered in OBJECT_ID_EXACT_NAMES:
        return "exact-name"
    if any(lowered.endswith(suffix) for suffix in OBJECT_ID_SUFFIXES):
        return "id-suffix"
    return None


def classify_privilege(method: str, path: str) -> dict[str, str]:
    """Decide whether an operation declares itself privileged.

    Privilege is inferred from naming convention. A path segment such as
    'admin' announces a privilege requirement, and BFLA is precisely the case
    where the implementation does not enforce what the URL promises.

    Args:
        method: Upper-case HTTP verb.
        path: Path template as written in the spec.

    Returns:
        A mapping of rule name to the evidence that triggered it. Empty if no
        rule matched.
    """
    signals: dict[str, str] = {}

    for segment in path.split("/"):
        if not segment or segment.startswith("{"):
            continue
        if segment.lower() in PRIVILEGED_PATH_SEGMENTS:
            signals["privileged-path-segment"] = segment
            break

    if method in STATE_CHANGING_METHODS:
        # Impact modifier only. Never sufficient on its own to imply privilege.
        signals["state-changing-method"] = method

    return signals


def _parse_parameter(raw: Any, document: dict[str, Any]) -> Parameter | None:
    """Convert one raw parameter entry into a Parameter."""
    resolved = _resolve_ref(raw, document)
    if not isinstance(resolved, dict):
        return None

    name = resolved.get("name")
    location = resolved.get("in")
    if not isinstance(name, str) or not isinstance(location, str):
        return None

    schema = _resolve_ref(resolved.get("schema") or {}, document)
    schema_type = schema.get("type") if isinstance(schema, dict) else None
    schema_example = schema.get("example") if isinstance(schema, dict) else None

    return Parameter(
        name=name,
        location=location,
        required=bool(resolved.get("required", location == "path")),
        schema_type=schema_type if isinstance(schema_type, str) else None,
        example=resolved.get("example", schema_example),
    )


def _synthesise_path_params(
    path: str, known: tuple[Parameter, ...]
) -> tuple[Parameter, ...]:
    """Create entries for path placeholders the spec did not document.

    A path template is authoritative: if it contains {document_id}, that input
    exists whether or not the specification lists it.
    """
    documented = {param.name for param in known if param.is_path_param}
    extra: list[Parameter] = []
    for name in PATH_PARAM_PATTERN.findall(path):
        if name not in documented:
            extra.append(
                Parameter(
                    name=name,
                    location="path",
                    required=True,
                    schema_type=None,
                    example=None,
                )
            )
    return tuple(extra)


def _request_body(
    raw: Any, document: dict[str, Any]
) -> tuple[bool, dict[str, Any] | None]:
    """Extract whether a JSON request body is required, and its schema."""
    resolved = _resolve_ref(raw, document)
    if not isinstance(resolved, dict):
        return False, None

    content = resolved.get("content")
    if not isinstance(content, dict):
        return bool(resolved.get("required", False)), None

    for media_type, media in content.items():
        if "json" not in media_type.lower() or not isinstance(media, dict):
            continue
        schema = _resolve_ref(media.get("schema") or {}, document)
        return (
            bool(resolved.get("required", False)),
            schema if isinstance(schema, dict) else None,
        )

    return bool(resolved.get("required", False)), None


def _requires_auth(operation: dict[str, Any], document: dict[str, Any]) -> bool:
    """Decide whether the spec declares a security requirement.

    An operation-level 'security' key overrides the document-level default,
    including the empty list, which explicitly means "no authentication".
    """
    if "security" in operation:
        security = operation["security"]
        return isinstance(security, list) and len(security) > 0

    security = document.get("security")
    return isinstance(security, list) and len(security) > 0


def _base_path(document: dict[str, Any]) -> str:
    """Return the server prefix, if the spec declares a relative one."""
    servers = document.get("servers")
    if not isinstance(servers, list) or not servers:
        return ""
    first = servers[0]
    if not isinstance(first, dict):
        return ""
    url = first.get("url")
    if not isinstance(url, str) or url.startswith(("http://", "https://")):
        return ""
    return url.rstrip("/")


def parse_spec(document: Any) -> Inventory:
    """Convert an OpenAPI document into an Inventory of operations.

    Args:
        document: The parsed OpenAPI JSON document.

    Returns:
        An Inventory listing every documented operation.

    Raises:
        SpecError: if the document is not a usable OpenAPI specification.
    """
    if not isinstance(document, dict):
        raise SpecError("specification is not a JSON object")

    paths = document.get("paths")
    if not isinstance(paths, dict):
        raise SpecError("specification has no 'paths' section")

    info = document.get("info") if isinstance(document.get("info"), dict) else {}
    operations: list[Operation] = []

    for path, path_item in sorted(paths.items()):
        path_item = _resolve_ref(path_item, document)
        if not isinstance(path_item, dict):
            continue

        # Parameters declared on the path item apply to every operation in it.
        shared_raw = path_item.get("parameters")
        shared: list[Parameter] = []
        if isinstance(shared_raw, list):
            for raw in shared_raw:
                parsed = _parse_parameter(raw, document)
                if parsed is not None:
                    shared.append(parsed)

        for method in HTTP_METHODS:
            raw_operation = path_item.get(method)
            if not isinstance(raw_operation, dict):
                continue

            params: list[Parameter] = list(shared)
            own_raw = raw_operation.get("parameters")
            if isinstance(own_raw, list):
                for raw in own_raw:
                    parsed = _parse_parameter(raw, document)
                    if parsed is not None:
                        params.append(parsed)

            params.extend(_synthesise_path_params(path, tuple(params)))

            heuristics: dict[str, str] = {}
            object_params: list[Parameter] = []
            for param in params:
                rule = classify_object_id(param.name, param.location)
                if rule is not None:
                    heuristics[param.name] = rule
                    object_params.append(param)

            body_required, body_schema = _request_body(
                raw_operation.get("requestBody"), document
            )

            operations.append(
                Operation(
                    method=method.upper(),
                    path=path,
                    operation_id=raw_operation.get("operationId"),
                    summary=raw_operation.get("summary")
                    or raw_operation.get("description"),
                    parameters=tuple(params),
                    requires_auth=_requires_auth(raw_operation, document),
                    request_body_required=body_required,
                    request_body_schema=body_schema,
                    object_id_params=tuple(object_params),
                    id_heuristics=heuristics,
                    privilege_signals=classify_privilege(method.upper(), path),
                )
            )

    if not operations:
        raise SpecError("specification declares no operations")

    return Inventory(
        title=str(info.get("title", "unknown")),
        version=str(info.get("version", "unknown")),
        base_path=_base_path(document),
        operations=tuple(operations),
    )