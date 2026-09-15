"""The common shape every tool's output is converted into.

Four tools describe the same finding four different ways. This project's
scanner names an endpoint by its OpenAPI template; ZAP names it by the full
concrete URL it happened to request; OFFAT names it by path; Schemathesis,
being spec-driven, names it by template again. The ground-truth manifest
keys endpoints by template, which means one of those four formats already
matches the answer key and three do not.

Leaving that unreconciled would not produce an obvious error. It would
produce a plausible one: a competitor that genuinely found a flaw would
score zero for it, and the resulting chapter would conclude something false
about the tool rather than something true. A benchmark written by the author
of one of the entrants cannot afford that, so every tool's output passes
through this module before anything is scored, and the endpoint resolution
rule is identical for all of them -- including this project's own scanner.

Two design decisions are load-bearing:

* Resolution is specificity-ordered. A literal path is always matched before
  a template that could also swallow it, so a finding is never credited to
  the wrong endpoint.
* Findings that cannot be resolved are kept, not dropped. An unmappable
  finding is recorded in the run's 'unmapped' list and surfaced in the
  results tables. Silently discarding a competitor's output would be the
  same offence as mis-matching it, just harder to notice.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import unquote, urlsplit

#: Version of the normalised-run document produced by this module.
NORMALISED_SCHEMA_VERSION = "1.0"


class NormalizationError(Exception):
    """Raised when a tool's output cannot be converted into the common shape."""


def utc_now_iso() -> str:
    """Current time as a timezone-aware ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Endpoint resolution
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _PathPattern:
    """One OpenAPI path template, compiled for matching concrete paths."""

    template: str
    regex: re.Pattern[str]
    parameter_count: int
    literal_length: int


class EndpointResolver:
    """Maps a concrete request path back to its OpenAPI path template.

    The ground-truth manifest keys endpoints as '{METHOD} {template}'. A tool
    that reports a flaw on /vulnerable/documents/103 is reporting it on the
    endpoint the manifest calls /vulnerable/documents/{document_id}, and
    unless the two are reconciled the tool scores zero for a flaw it did in
    fact find.

    Matching is ambiguous in general: given both /admin/users and
    /admin/{id}, the concrete path /admin/users matches both, and the
    template would happily accept 'users' as an identifier. Choosing wrongly
    costs two errors at once -- a false positive on one endpoint and a lost
    true positive on another. Patterns are therefore tried in specificity
    order: fewest placeholders first, and among equals the most literal text
    first, so a literal path is always tested before any template that could
    swallow it.
    """

    def __init__(self, templates: Iterable[str]) -> None:
        patterns = [self._compile(template) for template in templates]
        if not patterns:
            raise NormalizationError("no path templates supplied")
        self._patterns: tuple[_PathPattern, ...] = tuple(
            sorted(
                patterns,
                key=lambda pattern: (pattern.parameter_count, -pattern.literal_length),
            )
        )

    @property
    def templates(self) -> tuple[str, ...]:
        """Every known template, in the order they are tried."""
        return tuple(pattern.template for pattern in self._patterns)

    @classmethod
    def from_spec(cls, spec: dict[str, Any]) -> "EndpointResolver":
        """Build a resolver from a parsed OpenAPI document."""
        paths = spec.get("paths")
        if not isinstance(paths, dict) or not paths:
            raise NormalizationError("OpenAPI document declares no paths")
        return cls(paths.keys())

    @staticmethod
    def _compile(template: str) -> _PathPattern:
        parameter_count = 0
        literal_length = 0
        parts: list[str] = []
        for segment in template.split("/"):
            is_parameter = (
                segment.startswith("{") and segment.endswith("}") and len(segment) > 2
            )
            if is_parameter:
                parameter_count += 1
                # A placeholder spans exactly one path segment. Allowing it to
                # cross a '/' would let /a/{id} match /a/b/c, which is a
                # different endpoint entirely.
                parts.append(r"[^/]+")
            else:
                literal_length += len(segment)
                parts.append(re.escape(segment))
        return _PathPattern(
            template=template,
            regex=re.compile("^" + "/".join(parts) + "$"),
            parameter_count=parameter_count,
            literal_length=literal_length,
        )

    @staticmethod
    def normalise_path(url_or_path: str) -> str:
        """Reduce a URL or path to the bare path the spec would recognise.

        Tools report endpoints inconsistently: with and without the scheme
        and host, with query strings attached, percent-encoded, and with or
        without a trailing slash. None of those differences change which
        endpoint is meant, so all of them are stripped before matching.
        """
        split = urlsplit(url_or_path)
        path = unquote(split.path or "/")
        if not path.startswith("/"):
            path = "/" + path
        if len(path) > 1 and path.endswith("/"):
            path = path.rstrip("/")
        return path

    def resolve(self, url_or_path: str) -> str | None:
        """The template matching this path, or None if no template does."""
        path = self.normalise_path(url_or_path)
        for pattern in self._patterns:
            if pattern.regex.match(path):
                return pattern.template
        return None

    def key(self, method: str, url_or_path: str) -> str | None:
        """The ground-truth endpoint key for this request, or None."""
        template = self.resolve(url_or_path)
        if template is None:
            return None
        return f"{method.upper()} {template}"


# ---------------------------------------------------------------------------
# The normalised documents
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NormalisedFinding:
    """One finding, expressed in terms the ground truth can be matched against.

    'raw_endpoint' and the two 'native_' fields are kept deliberately. They
    are what the tool actually said, and without them a disputed row in the
    results table cannot be traced back to the tool's own output.
    """

    endpoint_key: str
    method: str
    path_template: str
    raw_endpoint: str
    vulnerability_class: str | None
    native_id: str
    native_name: str
    severity: str | None
    confidence: str | None
    has_evidence: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint_key": self.endpoint_key,
            "method": self.method,
            "path_template": self.path_template,
            "raw_endpoint": self.raw_endpoint,
            "vulnerability_class": self.vulnerability_class,
            "native_id": self.native_id,
            "native_name": self.native_name,
            "severity": self.severity,
            "confidence": self.confidence,
            "has_evidence": self.has_evidence,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "NormalisedFinding":
        return cls(
            endpoint_key=data["endpoint_key"],
            method=data["method"],
            path_template=data["path_template"],
            raw_endpoint=data.get("raw_endpoint", ""),
            vulnerability_class=data.get("vulnerability_class"),
            native_id=data.get("native_id", ""),
            native_name=data.get("native_name", ""),
            severity=data.get("severity"),
            confidence=data.get("confidence"),
            has_evidence=bool(data.get("has_evidence", False)),
        )


@dataclass(frozen=True)
class UnmappedFinding:
    """A finding whose endpoint could not be placed against the spec.

    Kept rather than discarded. An unmapped finding is not evidence that the
    tool found nothing; it is evidence that this harness could not interpret
    what it found, which is a fact about the harness and belongs in the
    results.
    """

    raw_endpoint: str
    method: str
    native_id: str
    native_name: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw_endpoint": self.raw_endpoint,
            "method": self.method,
            "native_id": self.native_id,
            "native_name": self.native_name,
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "UnmappedFinding":
        return cls(
            raw_endpoint=data.get("raw_endpoint", ""),
            method=data.get("method", ""),
            native_id=data.get("native_id", ""),
            native_name=data.get("native_name", ""),
            reason=data.get("reason", ""),
        )


@dataclass(frozen=True)
class ToolRun:
    """One tool, run once, against one target.

    Everything needed to reproduce the run and to defend the number it
    produced is recorded here: the tool's own reported version, the image it
    ran from, the exact invocation, and the wall-clock window. A results
    table that cannot be traced back to these fields is an assertion, not a
    measurement.
    """

    tool: str
    tool_version: str
    tool_kind: str
    tool_image: str
    target: str
    target_base_url: str
    invocation: str
    started_at: str
    finished_at: str
    duration_seconds: float
    exit_code: int
    requests_issued: int | None
    findings: tuple[NormalisedFinding, ...]
    unmapped: tuple[UnmappedFinding, ...]
    notes: tuple[str, ...] = ()
    repeat: int = 1
    schema_version: str = NORMALISED_SCHEMA_VERSION

    def endpoint_keys(self) -> set[str]:
        """Distinct endpoints carrying at least one finding."""
        return {finding.endpoint_key for finding in self.findings}

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tool": {
                "name": self.tool,
                "version": self.tool_version,
                "kind": self.tool_kind,
                "image": self.tool_image,
            },
            "target": {"name": self.target, "base_url": self.target_base_url},
            "invocation": self.invocation,
            "repeat": self.repeat,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": round(self.duration_seconds, 3),
            "exit_code": self.exit_code,
            "requests_issued": self.requests_issued,
            "findings": [finding.to_dict() for finding in self.findings],
            "unmapped": [entry.to_dict() for entry in self.unmapped],
            "notes": list(self.notes),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ToolRun":
        tool = data.get("tool", {})
        target = data.get("target", {})
        return cls(
            tool=tool.get("name", ""),
            tool_version=tool.get("version", ""),
            tool_kind=tool.get("kind", ""),
            tool_image=tool.get("image", ""),
            target=target.get("name", ""),
            target_base_url=target.get("base_url", ""),
            invocation=data.get("invocation", ""),
            started_at=data.get("started_at", ""),
            finished_at=data.get("finished_at", ""),
            duration_seconds=float(data.get("duration_seconds", 0.0)),
            exit_code=int(data.get("exit_code", 0)),
            requests_issued=data.get("requests_issued"),
            findings=tuple(
                NormalisedFinding.from_dict(item) for item in data.get("findings", [])
            ),
            unmapped=tuple(
                UnmappedFinding.from_dict(item) for item in data.get("unmapped", [])
            ),
            notes=tuple(data.get("notes", [])),
            repeat=int(data.get("repeat", 1)),
            schema_version=data.get("schema_version", NORMALISED_SCHEMA_VERSION),
        )


def run_filename(run: ToolRun) -> str:
    """A sortable, self-describing filename for one run.

    Naming the file after the run's own fields means a directory listing is
    already an index of the experiment, and no separate manifest can drift
    out of step with the files it describes.
    """
    stamp = re.sub(r"[^0-9]", "", run.started_at)[:14]
    return f"run-{run.target}-{run.tool}-r{run.repeat:02d}-{stamp}.json"


def save_run(run: ToolRun, output_dir: str | Path) -> Path:
    """Write a run as indented JSON and return where it landed."""
    directory = Path(output_dir) / "runs"
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / run_filename(run)
    destination.write_text(
        json.dumps(run.to_dict(), indent=2) + "\n", encoding="utf-8"
    )
    return destination


def load_run(path: str | Path) -> ToolRun:
    """Read a run back from disk, failing with a message that names the file."""
    source = Path(path)
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise NormalizationError(f"run not found: {source}") from exc
    except json.JSONDecodeError as exc:
        raise NormalizationError(f"{source}: not valid JSON ({exc})") from exc
    return ToolRun.from_dict(data)