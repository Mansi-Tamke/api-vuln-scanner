"""Obtaining, and proving, the credentials every competitor is given.

Each tool in this comparison logs in as an identity declared in
scanner.toml -- the same file, the same login path, the same header format
this project's own scanner uses. Reading credentials from anywhere else
would invite the obvious objection: that the competition was handed weaker
access than the tool being promoted.

The second function here matters more than the first. A scan that starts
with a dead token does not fail. It completes normally, quickly, and reports
nothing found, and that output is indistinguishable from a genuinely clean
target. This benchmark has already produced one such result by accident, so
authentication is proven before a scan begins rather than assumed and
discovered later.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import httpx


class CredentialError(Exception):
    """Raised when an identity cannot be logged in, or the token is dead."""


def scanner_settings(path: str | Path = "scanner.toml") -> dict:
    """The scanner's own configuration: target, auth scheme and identities."""
    source = Path(path)
    try:
        return tomllib.loads(source.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise CredentialError(f"could not read {source}: {exc}") from exc


def identity(settings: dict, name: str) -> dict:
    """One declared identity, by the name scanner.toml gives it."""
    for item in settings.get("identities", []):
        if item.get("name") == name:
            return item
    known = ", ".join(
        str(item.get("name")) for item in settings.get("identities", [])
    )
    raise CredentialError(
        f"scanner.toml declares no identity named {name!r}; known: {known}"
    )


def mint_token(settings: dict, name: str, timeout: float = 10.0) -> str:
    """Log in as one identity and return its raw token."""
    target = settings.get("target", {})
    auth = settings.get("auth", {})
    who = identity(settings, name)

    login_url = target.get("base_url", "").rstrip("/") + target.get(
        "login_path", "/auth/login"
    )
    payload = {
        auth.get("username_field", "username"): who["username"],
        auth.get("password_field", "password"): who["password"],
    }

    try:
        response = httpx.post(login_url, json=payload, timeout=timeout)
        response.raise_for_status()
        body = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise CredentialError(f"login failed for {name!r} at {login_url}: {exc}") from exc

    token = body.get("access_token") or body.get("token")
    if not token:
        raise CredentialError(
            f"login response for {name!r} carried no recognisable token; "
            f"fields present: {sorted(body)}"
        )
    return token


def header_value(settings: dict, token: str) -> str:
    """The Authorization header value, formatted as the scanner formats it."""
    template = settings.get("auth", {}).get("header_template", "Bearer {token}")
    return template.format(token=token)


def header_name(settings: dict) -> str:
    return settings.get("auth", {}).get("header_name", "Authorization")


def assert_token_works(settings: dict, value: str, timeout: float = 10.0) -> None:
    """Refuse to continue with credentials that do not actually authenticate.

    The verification endpoint returns only the caller's own identity and
    takes no parameters, so a non-200 from it has exactly one explanation.
    """
    target = settings.get("target", {})
    auth = settings.get("auth", {})
    verify_url = target.get("base_url", "").rstrip("/") + auth.get(
        "verify_path", "/auth/me"
    )

    try:
        response = httpx.get(
            verify_url, headers={header_name(settings): value}, timeout=timeout
        )
    except httpx.RequestError as exc:
        raise CredentialError(
            f"could not verify the token at {verify_url}: {exc}"
        ) from exc

    if response.status_code != 200:
        raise CredentialError(
            f"the token does not authenticate: {verify_url} returned HTTP "
            f"{response.status_code}. Refusing to scan unauthenticated, because "
            f"the result would be indistinguishable from a clean target."
        )
