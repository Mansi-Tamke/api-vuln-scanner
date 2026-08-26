"""Authentication management for the scanner engine.

To test whether one user can reach another user's data, the scanner must
genuinely act as several different users. This module logs each configured
identity in once, extracts its token, and returns a Session carrying the
headers needed to make later requests as that identity.

A silently broken login is the most dangerous failure a scanner can have: if
every token is invalid, every request is denied, and the scanner reports a
flawless target. Sessions are therefore verified, and an unauthenticated
control request is issued to confirm the target refuses anonymous access.

Verification also reads the target's own answer to "who am I". That observed
identifier, not the configured one, is what later ownership comparisons rely
on: a scanner should trust what the target says over what its operator typed.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from scanner.config import Identity, ScannerConfig
from scanner.http_client import HttpClient

#: Field names commonly used to carry the token in a login response.
TOKEN_FIELD_CANDIDATES = ("access_token", "accessToken", "token", "jwt", "id_token")

#: Field names commonly used to carry the caller's own identifier.
SELF_ID_FIELD_CANDIDATES = ("id", "user_id", "userId", "sub", "uid")

#: Field names commonly used to carry the caller's role.
SELF_ROLE_FIELD_CANDIDATES = ("role", "roles", "user_role", "scope")


class AuthError(Exception):
    """Raised when an identity cannot be authenticated.

    Carries the evidence identifier of the failed exchange so that the failure
    is as traceable as a success.
    """

    def __init__(
        self,
        message: str,
        *,
        evidence_id: str | None = None,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.evidence_id = evidence_id
        self.status_code = status_code


@dataclass(frozen=True)
class Session:
    """One authenticated identity and the headers that prove it."""

    identity: Identity
    token: str
    headers: dict[str, str]
    login_evidence_id: str
    verify_status: int | None = None
    verify_evidence_id: str | None = None
    observed_user_id: str | None = None
    observed_role: str | None = None

    @property
    def name(self) -> str:
        return self.identity.name

    @property
    def role(self) -> str:
        """The role to reason with: observed if available, configured if not."""
        return self.observed_role or self.identity.role

    @property
    def user_id(self) -> str:
        """The identifier to reason with: observed if available, else config."""
        return self.observed_user_id or self.identity.user_id

    @property
    def verified(self) -> bool | None:
        """True or False if verification ran, None if it was skipped."""
        if self.verify_status is None:
            return None
        return 200 <= self.verify_status < 300

    @property
    def identity_mismatch(self) -> str | None:
        """Describe any disagreement between configured and observed identity.

        A mismatch invalidates every ownership comparison that follows, so it
        is surfaced rather than silently resolved.
        """
        problems: list[str] = []
        if (
            self.observed_user_id is not None
            and self.observed_user_id != self.identity.user_id
        ):
            problems.append(
                f"user_id configured {self.identity.user_id}, "
                f"target reports {self.observed_user_id}"
            )
        if self.observed_role is not None and self.observed_role != self.identity.role:
            problems.append(
                f"role configured {self.identity.role}, "
                f"target reports {self.observed_role}"
            )
        return "; ".join(problems) if problems else None


@dataclass(frozen=True)
class LoginFailure:
    """A record of one identity that could not be authenticated."""

    identity: Identity
    reason: str
    status_code: int | None
    evidence_id: str | None


@dataclass(frozen=True)
class AuthResult:
    """The outcome of authenticating every configured identity."""

    sessions: dict[str, Session]
    failures: tuple[LoginFailure, ...]

    @property
    def ok(self) -> bool:
        return not self.failures

    @property
    def mismatches(self) -> tuple[tuple[str, str], ...]:
        """Identity name and description for every configuration mismatch."""
        return tuple(
            (session.name, session.identity_mismatch)
            for session in self.sessions.values()
            if session.identity_mismatch is not None
        )


def _first_field(payload: dict[str, Any], candidates: tuple[str, ...]) -> str | None:
    """Return the first candidate field present as a scalar, as a string."""
    for candidate in candidates:
        value = payload.get(candidate)
        if isinstance(value, bool):
            continue
        if isinstance(value, (str, int, float)) and str(value).strip():
            return str(value)
        if isinstance(value, list) and value and isinstance(value[0], str):
            return value[0]
    return None


def extract_token(payload: Any, field: str) -> str:
    """Pull the token string out of a parsed login response.

    Args:
        payload: The login response, already parsed from JSON.
        field: The field to read, or "auto" to try common field names.

    Returns:
        The token string.

    Raises:
        AuthError: if no usable token field is present.
    """
    if not isinstance(payload, dict):
        raise AuthError("login response was not a JSON object")

    if field.lower() != "auto":
        value = payload.get(field)
        if isinstance(value, str) and value:
            return value
        raise AuthError(
            f"login response has no non-empty string field '{field}' "
            f"(fields present: {sorted(payload)})"
        )

    for candidate in TOKEN_FIELD_CANDIDATES:
        value = payload.get(candidate)
        if isinstance(value, str) and value:
            return value

    raise AuthError(
        "could not auto-detect a token field in the login response "
        f"(fields present: {sorted(payload)}); set token_field in scanner.toml"
    )


class AuthManager:
    """Logs identities in and holds their sessions for the duration of a scan."""

    def __init__(self, config: ScannerConfig, client: HttpClient) -> None:
        self._config = config
        self._client = client

    def login(self, identity: Identity) -> Session:
        """Authenticate one identity.

        Raises:
            AuthError: if the target is unreachable, rejects the credentials,
                or returns a response with no recognisable token.
        """
        auth = self._config.auth
        credentials = {
            auth.username_field: identity.username,
            auth.password_field: identity.password,
        }

        result = self._client.post(
            self._config.target.login_url,
            json_body=credentials,
            label=f"login:{identity.name}",
            identity=identity.name,
        )

        if not result.reached_target:
            raise AuthError(
                f"target unreachable: {result.error}",
                evidence_id=result.evidence_id,
            )

        if not 200 <= (result.status_code or 0) < 300:
            raise AuthError(
                f"login returned HTTP {result.status_code}",
                evidence_id=result.evidence_id,
                status_code=result.status_code,
            )

        try:
            token = extract_token(result.json(), auth.token_field)
        except AuthError as exc:
            raise AuthError(
                str(exc),
                evidence_id=result.evidence_id,
                status_code=result.status_code,
            ) from exc

        return Session(
            identity=identity,
            token=token,
            headers=auth.header(token),
            login_evidence_id=result.evidence_id,
        )

    def verify(self, session: Session) -> Session:
        """Confirm the target accepts this token and record who it says we are.

        Returns the session unchanged if no verify_path is configured.
        """
        verify_path = self._config.auth.verify_path
        if verify_path is None:
            return session

        result = self._client.get(
            self._config.target.url(verify_path),
            headers=session.headers,
            label=f"verify:{session.name}",
            identity=session.name,
        )

        observed_id: str | None = None
        observed_role: str | None = None
        payload = result.json()
        if isinstance(payload, dict):
            observed_id = _first_field(payload, SELF_ID_FIELD_CANDIDATES)
            observed_role = _first_field(payload, SELF_ROLE_FIELD_CANDIDATES)

        return replace(
            session,
            verify_status=result.status_code,
            verify_evidence_id=result.evidence_id,
            observed_user_id=observed_id,
            observed_role=observed_role,
        )

    def check_anonymous(self) -> int | None:
        """Request the verify endpoint with no credentials at all.

        This is the scanner's negative control. A correctly protected target
        answers 401 or 403. If it answers 200, then a later "the request
        succeeded" result proves nothing, because everyone succeeds.

        Returns:
            The status code, or None if no verify_path is configured.
        """
        verify_path = self._config.auth.verify_path
        if verify_path is None:
            return None

        result = self._client.get(
            self._config.target.url(verify_path),
            label="verify:anonymous",
            identity=None,
        )
        return result.status_code

    def login_all(self) -> AuthResult:
        """Authenticate and verify every configured identity.

        Individual failures are collected rather than raised, so that one bad
        credential does not hide the state of the others.
        """
        sessions: dict[str, Session] = {}
        failures: list[LoginFailure] = []

        for identity in self._config.identities:
            try:
                session = self.verify(self.login(identity))
            except AuthError as exc:
                failures.append(
                    LoginFailure(
                        identity=identity,
                        reason=str(exc),
                        status_code=exc.status_code,
                        evidence_id=exc.evidence_id,
                    )
                )
                continue
            sessions[identity.name] = session

        return AuthResult(sessions=sessions, failures=tuple(failures))