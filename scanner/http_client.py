"""HTTP transport layer for the scanner engine.

All outbound traffic passes through HttpClient, which enforces timeouts,
paces requests, retries transport failures, and records every exchange to the
evidence log. HTTP status codes are never retried: to this scanner a 401 or
403 is a measurement, not an error.
"""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from dataclasses import dataclass
from types import TracebackType
from typing import Any

import httpx

from scanner import __version__
from scanner.config import ScanConfig
from scanner.evidence import EvidenceLog, redact_headers, truncate

USER_AGENT = f"api-vuln-scanner/{__version__}"


@dataclass(frozen=True)
class HttpResult:
    """The outcome of one HTTP exchange, plus its evidence reference."""

    evidence_id: str
    label: str
    identity: str | None
    method: str
    url: str
    status_code: int | None
    elapsed_ms: float
    attempts: int
    headers: dict[str, str]
    body: str
    error: str | None

    @property
    def reached_target(self) -> bool:
        """True if the server answered at all, whatever the status code."""
        return self.status_code is not None

    def json(self) -> Any | None:
        """Parse the body as JSON, or return None if it is not JSON."""
        if not self.body:
            return None
        try:
            return json.loads(self.body)
        except ValueError:
            return None


class HttpClient:
    """A pacing, retrying, evidence-recording HTTP client."""

    #: Base delay for exponential backoff between retry attempts.
    RETRY_BACKOFF_SECONDS = 0.5

    def __init__(self, scan: ScanConfig, evidence: EvidenceLog | None = None) -> None:
        self._scan = scan
        self._evidence = evidence
        self._last_request_at = 0.0
        self._client = httpx.Client(
            timeout=scan.request_timeout,
            # A redirect is an authorization decision. Record it, do not chase it.
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT},
        )

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        json_body: Any | None = None,
        label: str = "request",
        identity: str | None = None,
    ) -> HttpResult:
        """Send one request, retrying only on transport failures.

        Args:
            method: HTTP verb, e.g. "GET".
            url: Absolute URL to request.
            headers: Extra request headers.
            params: Query-string parameters.
            json_body: Object to send as a JSON request body.
            label: What the scanner was trying to do, for the evidence log.
            identity: Name of the identity used, for the evidence log.

        Returns:
            An HttpResult. Check .reached_target before trusting .status_code.
        """
        verb = method.upper()
        request_headers = dict(headers or {})
        max_attempts = self._scan.max_retries + 1
        last_error: str | None = None
        attempts = 0
        overall_start = time.perf_counter()

        while attempts < max_attempts:
            attempts += 1
            self._pace()
            attempt_start = time.perf_counter()
            try:
                response = self._client.request(
                    verb,
                    url,
                    headers=request_headers,
                    params=params,
                    json=json_body,
                )
            except httpx.TransportError as exc:
                # No answer from the server: worth another try.
                last_error = f"{type(exc).__name__}: {exc}"
                if attempts < max_attempts:
                    time.sleep(self.RETRY_BACKOFF_SECONDS * attempts)
                continue

            # Any status code is a valid measurement. Return it as-is.
            return self._record(
                label=label,
                identity=identity,
                method=verb,
                url=str(response.request.url),
                request_headers=request_headers,
                request_body=json_body,
                status_code=response.status_code,
                response_headers=dict(response.headers),
                body=response.text,
                elapsed_ms=(time.perf_counter() - attempt_start) * 1000.0,
                attempts=attempts,
                error=None,
            )

        return self._record(
            label=label,
            identity=identity,
            method=verb,
            url=url,
            request_headers=request_headers,
            request_body=json_body,
            status_code=None,
            response_headers={},
            body="",
            elapsed_ms=(time.perf_counter() - overall_start) * 1000.0,
            attempts=attempts,
            error=last_error,
        )

    def get(self, url: str, **kwargs: Any) -> HttpResult:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> HttpResult:
        return self.request("POST", url, **kwargs)

    def _pace(self) -> None:
        """Enforce the minimum interval between outbound requests."""
        delay = self._scan.delay_between_requests
        if delay <= 0:
            return
        waited = time.monotonic() - self._last_request_at
        if waited < delay:
            time.sleep(delay - waited)
        self._last_request_at = time.monotonic()

    def _record(
        self,
        *,
        label: str,
        identity: str | None,
        method: str,
        url: str,
        request_headers: dict[str, str],
        request_body: Any | None,
        status_code: int | None,
        response_headers: dict[str, str],
        body: str,
        elapsed_ms: float,
        attempts: int,
        error: str | None,
    ) -> HttpResult:
        """Build the result object and write the exchange to the evidence log."""
        evidence_id = self._evidence.next_id() if self._evidence else "ev-none"

        if self._evidence is not None:
            self._evidence.record(
                {
                    "evidence_id": evidence_id,
                    "label": label,
                    "identity": identity,
                    "request": {
                        "method": method,
                        "url": url,
                        "headers": redact_headers(request_headers),
                        "body": request_body,
                    },
                    "response": {
                        "status_code": status_code,
                        "headers": response_headers,
                        "body": truncate(body),
                        "body_length": len(body),
                    },
                    "elapsed_ms": round(elapsed_ms, 2),
                    "attempts": attempts,
                    "error": error,
                }
            )

        return HttpResult(
            evidence_id=evidence_id,
            label=label,
            identity=identity,
            method=method,
            url=url,
            status_code=status_code,
            elapsed_ms=elapsed_ms,
            attempts=attempts,
            headers=response_headers,
            body=body,
            error=error,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "HttpClient":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()