"""Concrete request construction for the scanner engine.

An Operation from the specification is a template: GET /documents/{id} cannot
be sent until {id} carries a value. This module turns a template plus a set of
parameter values into a request the HTTP client can issue.

Methods are separated into safe and state-changing. Discovery uses safe
methods only: a scanner that destroys data while mapping a target is
unacceptable on any system the operator does not own.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from scanner.config import TargetConfig
from scanner.spec import PATH_PARAM_PATTERN, Operation

#: Methods that do not alter server state and are safe to send during mapping.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

#: Placeholder values used when a request body must be synthesised.
TYPE_DEFAULTS: dict[str, Any] = {
    "string": "scanner-probe",
    "integer": 1,
    "number": 1.0,
    "boolean": False,
    "array": [],
    "object": {},
}


class BuildError(Exception):
    """Raised when an operation cannot be turned into a concrete request."""


@dataclass(frozen=True)
class ConcreteRequest:
    """One fully specified request, ready to send."""

    operation: Operation
    method: str
    path: str
    url: str
    path_values: dict[str, str]
    json_body: Any | None

    @property
    def is_safe(self) -> bool:
        return self.method in SAFE_METHODS


def fill_path(template: str, values: Mapping[str, Any]) -> str:
    """Substitute path parameters into a path template.

    Values are percent-encoded so that an identifier containing a slash cannot
    change which endpoint is addressed.

    Args:
        template: Path template, e.g. /documents/{document_id}.
        values: Value for each placeholder in the template.

    Returns:
        The concrete path.

    Raises:
        BuildError: if any placeholder has no value.
    """
    required = PATH_PARAM_PATTERN.findall(template)
    missing = [name for name in required if name not in values]
    if missing:
        raise BuildError(
            f"cannot build {template}: no value for {', '.join(sorted(missing))}"
        )

    filled = template
    for name in required:
        encoded = quote(str(values[name]), safe="")
        filled = filled.replace("{" + name + "}", encoded)
    return filled


def synthesise_body(schema: dict[str, Any] | None) -> Any | None:
    """Build a minimal JSON body satisfying a schema's required properties.

    Only required properties are populated: a smaller body is less likely to
    be rejected for reasons unrelated to authorization, which keeps the
    measurement about access control rather than input validation.
    """
    if not isinstance(schema, dict):
        return None

    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return {}

    required = schema.get("required")
    required_names = set(required) if isinstance(required, list) else set(properties)

    body: dict[str, Any] = {}
    for name, definition in properties.items():
        if name not in required_names:
            continue
        schema_type = (
            definition.get("type") if isinstance(definition, dict) else None
        )
        body[name] = TYPE_DEFAULTS.get(schema_type, "scanner-probe")
    return body


def build_request(
    target: TargetConfig,
    operation: Operation,
    path_values: Mapping[str, Any],
    json_body: Any | None = None,
) -> ConcreteRequest:
    """Turn an operation template into a request that can be sent.

    Args:
        target: Target configuration, used to build the absolute URL.
        operation: The operation to instantiate.
        path_values: A value for each path placeholder.
        json_body: Explicit body, or None to synthesise one when required.

    Returns:
        A ConcreteRequest.

    Raises:
        BuildError: if a required path parameter has no value.
    """
    path = fill_path(operation.path, path_values)

    body = json_body
    if body is None and operation.request_body_required:
        body = synthesise_body(operation.request_body_schema)

    return ConcreteRequest(
        operation=operation,
        method=operation.method,
        path=path,
        url=target.url(path),
        path_values={key: str(value) for key, value in path_values.items()},
        json_body=body,
    )