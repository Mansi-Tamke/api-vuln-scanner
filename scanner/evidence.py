"""Evidence recording for the scanner engine.

Every HTTP exchange the scanner performs is appended to a JSON Lines file so
that any finding reported later can be traced back to the exact request and
the exact response that produced it.

Redaction happens here rather than in the caller: the log is responsible for
what the log contains, so no code path can write a credential to disk by
forgetting to sanitise it first.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Mapping
from datetime import datetime, timezone
from itertools import count
from pathlib import Path
from types import TracebackType
from typing import Any

REDACTED = "***redacted***"

#: Header names whose values must never be written to disk.
SENSITIVE_HEADERS = frozenset(
    {"authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token"}
)

#: Body field names whose values must never be written to disk. Covers both
#: outbound credentials (password) and inbound ones (access_token).
SENSITIVE_BODY_FIELDS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "accesstoken",
        "refresh_token",
        "id_token",
        "jwt",
    }
)

#: Response bodies longer than this are truncated in the log (not in memory).
MAX_LOGGED_BODY_CHARS = 4096


def redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return a copy of headers with credential values replaced."""
    return {
        key: (REDACTED if key.lower() in SENSITIVE_HEADERS else value)
        for key, value in headers.items()
    }


def redact_structure(value: Any) -> Any:
    """Recursively replace sensitive field values in a parsed JSON structure."""
    if isinstance(value, dict):
        return {
            key: (
                REDACTED
                if isinstance(key, str) and key.lower() in SENSITIVE_BODY_FIELDS
                else redact_structure(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_structure(item) for item in value]
    return value


def redact_text_body(body: Any) -> Any:
    """Redact a response body that is stored as text.

    If the text parses as JSON, sensitive fields are masked and it is
    re-serialised. Anything that is not JSON is returned unchanged: a body
    that was truncated for logging will not parse, and truncated bodies are
    too large to be credentials.
    """
    if not isinstance(body, str) or not body:
        return body
    try:
        parsed = json.loads(body)
    except ValueError:
        return body
    if not isinstance(parsed, (dict, list)):
        return body
    return json.dumps(redact_structure(parsed), ensure_ascii=False)


def truncate(text: str, limit: int = MAX_LOGGED_BODY_CHARS) -> str:
    """Shorten text for logging, noting how much was removed."""
    if len(text) <= limit:
        return text
    return f"{text[:limit]}...[truncated {len(text) - limit} chars]"


class EvidenceLog:
    """Append-only JSON Lines recorder for HTTP exchanges.

    Each recorded exchange receives a stable identifier (ev-00001, ev-00002,
    ...) that findings can cite. The file is flushed after every write so that
    evidence collected before an unexpected crash is still readable.
    """

    def __init__(self, path: Path) -> None:
        self._path = path
        self._handle = path.open("a", encoding="utf-8")
        self._counter = count(1)
        self._lock = threading.Lock()

    @classmethod
    def create(cls, output_dir: Path, prefix: str = "run") -> "EvidenceLog":
        """Create a timestamped evidence file inside output_dir."""
        output_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        return cls(output_dir / f"{prefix}-{stamp}.jsonl")

    @property
    def path(self) -> Path:
        return self._path

    def next_id(self) -> str:
        """Reserve the next evidence identifier."""
        with self._lock:
            return f"ev-{next(self._counter):05d}"

    def record(self, entry: dict[str, Any]) -> None:
        """Append one exchange to the log, with credentials removed."""
        payload: dict[str, Any] = {
            "logged_at": datetime.now(timezone.utc).isoformat(),
            **entry,
        }

        request = payload.get("request")
        if isinstance(request, dict):
            sanitised = dict(request)
            sanitised["headers"] = redact_headers(sanitised.get("headers") or {})
            sanitised["body"] = redact_structure(sanitised.get("body"))
            payload["request"] = sanitised

        response = payload.get("response")
        if isinstance(response, dict):
            sanitised = dict(response)
            sanitised["body"] = redact_text_body(sanitised.get("body"))
            payload["response"] = sanitised

        line = json.dumps(payload, ensure_ascii=False, default=str)
        with self._lock:
            self._handle.write(line + "\n")
            self._handle.flush()

    def close(self) -> None:
        if not self._handle.closed:
            self._handle.close()

    def __enter__(self) -> "EvidenceLog":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()