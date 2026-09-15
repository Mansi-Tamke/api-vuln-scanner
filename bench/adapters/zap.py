"""Adapter for OWASP ZAP -- the general-purpose DAST baseline.

ZAP is the tool every reviewer expects to see in this comparison, which
makes how it is configured more important than how it performs. An
unauthenticated ZAP scan of an API that answers 401 to everything finds
nothing and proves nothing: it measures the configuration, not the tool. So
this adapter gives ZAP every advantage the benchmark can give it --
the OpenAPI specification so it need not guess the attack surface, a valid
bearer token for a real user, and the alpha rule set rather than the default
subset -- and then refuses to record the run at all if the authentication
did not actually take.

That refusal is not defensive programming. A run whose header silently
failed produces a clean, plausible, entirely wrong zero, and nothing in
ZAP's own report announces it. The precondition below is the only thing
standing between that and a published result.

Credentials are read from scanner.toml, so ZAP logs in by the same path,
as the same identity, with the same header format as this project's own
scanner. Nobody can claim it was handed weaker credentials.

One asymmetry cannot be fixed by configuration and should be reported
rather than engineered around: ZAP accepts a single static header, so it
scans as one identity. Holding several identities at once and comparing
what each receives is not a setting it lacks -- it is the capability the
class of tool does not have, and it is what this project's contribution
consists of.
"""

from __future__ import annotations

import json
import re
import subprocess
import tomllib
from pathlib import Path
from time import perf_counter

import httpx

from bench.adapters import AdapterContext, AdapterError, AdapterResult
from bench.classify import classify
from bench.normalize import (
    NormalisedFinding,
    ToolRun,
    UnmappedFinding,
    utc_now_iso,
)

#: The identity ZAP scans as. A standard user, not an administrator: on a
#: vulnerable endpoint this is the caller whose success constitutes the
#: violation, so it is the most favourable single identity ZAP could have.
_SCAN_IDENTITY = "alice"

#: zap-api-scan.py exits 0 with no failures, 1 with failures, 2 with
#: warnings only. All three mean the scan ran. Anything else did not.
_SUCCESS_EXIT_CODES = (0, 1, 2)

#: ZAP is slow and thorough. This ceiling turns a hung container into a
#: failed benchmark rather than a stalled one.
_TIMEOUT_SECONDS = 1800


def _scanner_settings() -> dict:
    """Target and identity settings, read from the scanner's own config."""
    path = Path("scanner.toml")
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise AdapterError(f"could not read {path}: {exc}") from exc


def _mint_token(settings: dict, timeout: float) -> tuple[str, str]:
    """Log in as the scan identity and return (token, header value)."""
    target = settings.get("target", {})
    auth = settings.get("auth", {})
    identities = settings.get("identities", [])

    identity = next(
        (item for item in identities if item.get("name") == _SCAN_IDENTITY), None
    )
    if identity is None:
        raise AdapterError(
            f"scanner.toml declares no identity named {_SCAN_IDENTITY!r}"
        )

    login_url = target.get("base_url", "").rstrip("/") + target.get(
        "login_path", "/auth/login"
    )
    payload = {
        auth.get("username_field", "username"): identity["username"],
        auth.get("password_field", "password"): identity["password"],
    }

    try:
        response = httpx.post(login_url, json=payload, timeout=timeout)
        response.raise_for_status()
        body = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise AdapterError(f"login failed at {login_url}: {exc}") from exc

    token = body.get("access_token") or body.get("token")
    if not token:
        raise AdapterError(
            f"login response from {login_url} carried no recognisable token; "
            f"fields present: {sorted(body)}"
        )

    template = auth.get("header_template", "Bearer {token}")
    return token, template.format(token=token)


def _assert_token_works(settings: dict, header_value: str, timeout: float) -> None:
    """Refuse to start a scan whose credentials do not actually work.

    A scan that begins with a dead token finishes normally and reports
    nothing found. That output is indistinguishable from a genuinely clean
    target, and it is exactly the result this benchmark must never publish
    by accident.
    """
    target = settings.get("target", {})
    auth = settings.get("auth", {})
    verify_url = target.get("base_url", "").rstrip("/") + auth.get(
        "verify_path", "/auth/me"
    )
    header_name = auth.get("header_name", "Authorization")

    try:
        response = httpx.get(
            verify_url, headers={header_name: header_value}, timeout=timeout
        )
    except httpx.RequestError as exc:
        raise AdapterError(
            f"could not verify the token at {verify_url}: {exc}"
        ) from exc

    if response.status_code != 200:
        raise AdapterError(
            f"the token does not authenticate: {verify_url} returned "
            f"HTTP {response.status_code}. Refusing to run ZAP unauthenticated, "
            f"because the result would look like a clean scan."
        )


def _normalise_alerts(report: dict, resolver):
    """One finding per (alert, endpoint) pair, deduplicated.

    A single ZAP alert can carry dozens of instances across several
    endpoints. Counting each instance separately would let a header alert
    outweigh a genuine authorization finding in every total, so instances
    are collapsed onto the endpoints they concern.
    """
    findings: dict[tuple[str, str], NormalisedFinding] = {}
    unmapped: dict[tuple[str, str], UnmappedFinding] = {}

    for site in report.get("site", []):
        for alert in site.get("alerts", []):
            name = alert.get("name", "")
            plugin_id = str(alert.get("pluginid", ""))
            vulnerability_class = classify(name, alert.get("desc"))
            severity = (alert.get("riskdesc") or "").split(" ")[0].lower() or None
            confidence = alert.get("confidence")

            for instance in alert.get("instances", []):
                uri = instance.get("uri", "")
                method = (instance.get("method") or "GET").upper()
                key = resolver.key(method, uri)

                if key is None:
                    unmapped.setdefault(
                        (plugin_id, f"{method} {uri}"),
                        UnmappedFinding(
                            raw_endpoint=uri,
                            method=method,
                            native_id=plugin_id,
                            native_name=name,
                            reason=(
                                "path not present in the target's OpenAPI document"
                            ),
                        ),
                    )
                    continue

                findings.setdefault(
                    (plugin_id, key),
                    NormalisedFinding(
                        endpoint_key=key,
                        method=method,
                        path_template=key.split(" ", 1)[1],
                        raw_endpoint=uri,
                        vulnerability_class=vulnerability_class,
                        native_id=plugin_id,
                        native_name=name,
                        severity=severity,
                        confidence=confidence,
                        # ZAP records the request and response evidence that
                        # triggered each alert.
                        has_evidence=bool(instance.get("evidence")),
                    ),
                )

    return tuple(findings.values()), tuple(unmapped.values())


def _image_version(image: str) -> str:
    """The image tag, which is the only version ZAP reliably exposes here."""
    return image.rsplit(":", 1)[-1] if ":" in image else "unknown"


def run(context: AdapterContext) -> AdapterResult:
    settings = _scanner_settings()
    timeout = context.config.run.request_timeout

    _, header_value = _mint_token(settings, timeout)
    _assert_token_works(settings, header_value, timeout)

    work_dir = Path(context.config.run.output_dir) / "zap"
    work_dir.mkdir(parents=True, exist_ok=True)
    report_name = f"zap-{context.target.name}-r{context.repeat:02d}.json"
    report_path = work_dir / report_name
    stdout_path = work_dir / report_name.replace(".json", "-stdout.txt")

    command = [
        "docker",
        "run",
        "--rm",
        "-e",
        f"ZAP_AUTH_HEADER_VALUE={header_value}",
        "-v",
        f"{work_dir.resolve()}:/zap/wrk:rw",
        context.tool.image,
        "zap-api-scan.py",
        "-t",
        context.target.container_base_url + context.target.openapi_path,
        "-f",
        "openapi",
        # The alpha rules as well as the release ones: the widest ruleset
        # ZAP offers, so no finding is missed for want of a scan policy.
        "-a",
        "-J",
        report_name,
    ]

    started_at = utc_now_iso()
    clock = perf_counter()
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=_TIMEOUT_SECONDS
        )
    except FileNotFoundError as exc:
        raise AdapterError("docker is not on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise AdapterError(
            f"ZAP did not finish within {_TIMEOUT_SECONDS}s"
        ) from exc
    duration = perf_counter() - clock
    finished_at = utc_now_iso()

    # The console output lists every scan rule ZAP ran and passed. That list
    # is the clearest available evidence of what this class of tool does and
    # does not look for, so it is kept as an artefact rather than discarded.
    stdout_path.write_text(
        completed.stdout + "\n" + completed.stderr, encoding="utf-8"
    )

    if completed.returncode not in _SUCCESS_EXIT_CODES:
        tail = (completed.stderr or completed.stdout).strip().splitlines()
        raise AdapterError(
            f"ZAP exited {completed.returncode}: "
            f"{tail[-1] if tail else 'no output'} (see {stdout_path})"
        )

    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AdapterError(f"could not read {report_path}: {exc}") from exc

    findings, unmapped = _normalise_alerts(report, context.resolver)

    urls = {
        instance.get("uri", "")
        for site in report.get("site", [])
        for alert in site.get("alerts", [])
        for instance in alert.get("instances", [])
    }
    # ZAP splits its output: the PASS rule list goes to stdout while the
    # import summary is logged to stderr. Searching only one of them loses
    # half the record, so both are searched together.
    console = completed.stdout + "\n" + completed.stderr
    imported = re.search(r"Number of Imported URLs:\s*(\d+)", console)
    rules_passed = len(re.findall(r"^PASS:", console, flags=re.MULTILINE))

    record = ToolRun(
        tool=context.tool.name,
        tool_version=_image_version(context.tool.image),
        tool_kind=context.tool.kind,
        tool_image=context.tool.image,
        target=context.target.name,
        target_base_url=context.target.container_base_url,
        invocation=" ".join(
            # The token is redacted: these run files are committed evidence.
            "ZAP_AUTH_HEADER_VALUE=<redacted>"
            if part.startswith("ZAP_AUTH_HEADER_VALUE=")
            else part
            for part in command
        ),
        started_at=started_at,
        finished_at=finished_at,
        duration_seconds=duration,
        exit_code=completed.returncode,
        # ZAP reports URLs, not request counts. Recording a URL total in a
        # field named requests_issued would make an incomparable number look
        # comparable, so the honest value is None and the counts go in notes.
        requests_issued=None,
        findings=findings,
        unmapped=unmapped,
        notes=(
            f"authenticated as {_SCAN_IDENTITY} (verified before scanning)",
            f"spec URLs imported: {imported.group(1) if imported else 'unknown'}",
            f"distinct URLs in report: {len(urls)}",
            f"scan rules passed: {rules_passed}",
            f"console output: {stdout_path}",
            "single static identity: ZAP cannot hold several identities at once",
        ),
        repeat=context.repeat,
    )

    # ZAP declares no coverage, so its true negatives are assumed rather
    # than earned, and the score document will say so.
    return AdapterResult(run=record, coverage=None)
