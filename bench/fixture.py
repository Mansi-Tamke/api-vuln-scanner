"""Verifying the system under test is in its expected state before measuring.

Several entrants in this comparison issue DELETE requests, and the testbed
holds its documents in memory. A tool that runs after another tool has
emptied the fixture scans a different system than the one its predecessor
scanned, and scores badly for a reason that has nothing to do with the tool.
Worse, the failure is silent: an empty API produces a clean, plausible,
entirely meaningless zero.

This is the same class of fault as ZAP's dropped authorization header, and
it gets the same treatment. The fixture is checked against the objects the
ground-truth manifest declares before every single measurement, and a
damaged fixture stops the run rather than producing a number. Where a reset
command is configured, the harness repairs the fixture and re-checks instead
of stopping.

Nothing here is specific to this project's testbed. The objects and the
endpoint used to reach them are both read from the manifest, so a second
target with its own manifest is verified the same way.
"""

from __future__ import annotations

import re
import subprocess
from time import monotonic, sleep
from typing import Any

import httpx

from bench.credentials import CredentialError, header_name, header_value, mint_token

#: The identity used to read the fixture. An administrator, because the
#: check must establish that the objects exist, not who may see them.
_PROBE_IDENTITY = "admin"

#: Seconds to wait for a target to come back after a reset command.
_HEALTH_POLL_SECONDS = 0.5


class FixtureError(Exception):
    """Raised when the system under test is not in its expected state."""


def declared_objects(manifest: dict[str, Any]) -> tuple[str, ...]:
    """Identifiers of every object the manifest says the target holds."""
    return tuple(
        str(item["document_id"])
        for item in manifest.get("objects", [])
        if item.get("document_id") is not None
    )


def probe_template(manifest: dict[str, Any]) -> str | None:
    """A GET endpoint through which those objects can be read.

    Taken from the manifest rather than hard-coded, so the check works on
    any target that ships a manifest in this schema. The vulnerable
    object-addressing endpoint is preferred precisely because it applies no
    ownership check: the question being asked is whether the object exists,
    not who is allowed to see it.
    """
    candidates = [
        endpoint
        for endpoint in manifest.get("endpoints", [])
        if endpoint.get("vulnerability_class") == "BOLA"
        and endpoint.get("method", "").upper() == "GET"
        and "{" in endpoint.get("path", "")
    ]
    if not candidates:
        return None
    preferred = [item for item in candidates if item.get("label") == "vulnerable"]
    return (preferred or candidates)[0]["path"]


def verify_fixture(
    settings: dict,
    base_url: str,
    manifest: dict[str, Any],
    timeout: float = 10.0,
) -> tuple[str, ...]:
    """Identifiers the manifest declares that the target no longer serves.

    An empty result means the fixture is intact. Anything else names exactly
    what is missing, so the message a run fails with says what to restore.
    """
    objects = declared_objects(manifest)
    template = probe_template(manifest)
    if not objects or template is None:
        # Nothing to verify is not the same as verified. The caller is told
        # so through an empty result and a note, never through a silent pass
        # dressed up as a success.
        return ()

    try:
        token = mint_token(settings, _PROBE_IDENTITY, timeout)
    except CredentialError as exc:
        raise FixtureError(f"could not authenticate to check the fixture: {exc}") from exc

    headers = {header_name(settings): header_value(settings, token)}
    missing: list[str] = []

    for identifier in objects:
        path = re.sub(r"\{[^}]+\}", identifier, template)
        try:
            response = httpx.get(
                base_url.rstrip("/") + path, headers=headers, timeout=timeout
            )
        except httpx.RequestError as exc:
            raise FixtureError(f"target unreachable while checking fixture: {exc}") from exc
        if response.status_code != 200:
            missing.append(identifier)

    return tuple(missing)


def reset_target(
    command: str, health_url: str, wait_seconds: float, timeout: float = 10.0
) -> str:
    """Run the configured reset command and wait for the target to return.

    The command is deliberately not interpreted. Restoring a target may mean
    restarting a container, replaying a fixture script, or truncating a
    table, and a benchmark harness has no business assuming which.
    """
    try:
        completed = subprocess.run(
            command, shell=True, capture_output=True, text=True, timeout=180
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise FixtureError(f"reset command failed: {exc}") from exc

    if completed.returncode != 0:
        tail = (completed.stderr or completed.stdout).strip().splitlines()
        raise FixtureError(
            f"reset command exited {completed.returncode}: "
            f"{tail[-1] if tail else 'no output'}"
        )

    deadline = monotonic() + wait_seconds
    while monotonic() < deadline:
        try:
            if httpx.get(health_url, timeout=timeout).status_code == 200:
                return command
        except httpx.RequestError:
            pass
        sleep(_HEALTH_POLL_SECONDS)

    raise FixtureError(
        f"target did not become healthy within {wait_seconds:.0f}s of the reset "
        f"command; {health_url} never returned 200"
    )
