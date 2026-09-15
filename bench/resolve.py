"""`python -m bench resolve` -- proving the endpoint resolver is correct.

The resolver is the component with the most quiet failure modes in the whole
harness. A wrong mapping does not raise; it moves a finding from one endpoint
to another, and the resulting accuracy figure is wrong in a way that looks
entirely plausible.

So the resolver is not tested only against invented paths. It is run against
every test case in the target's own ground-truth manifest, where each case
already states which endpoint it belongs to. That gives an independent answer
to compare against: sixteen real request paths, sixteen declared endpoints,
and no opportunity for the check to agree with the resolver by construction.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from bench.config import BenchConfigError, load_config
from bench.normalize import EndpointResolver, NormalizationError


def _manifest_endpoint_keys(manifest: dict) -> dict[str, str]:
    """endpoint_id -> '{METHOD} {template}', from the manifest's own labels."""
    keys: dict[str, str] = {}
    for endpoint in manifest.get("endpoints", []):
        endpoint_id = endpoint.get("endpoint_id")
        method = endpoint.get("method")
        path = endpoint.get("path")
        if endpoint_id and method and path:
            keys[endpoint_id] = f"{method.upper()} {path}"
    return keys


def run_resolve(
    config_path: str | None, target_name: str, samples: list[str]
) -> int:
    """Resolve ad-hoc samples, or cross-check the whole ground-truth manifest."""
    try:
        config = load_config(config_path)
        target = config.target(target_name)
    except BenchConfigError as exc:
        print(f"ERROR: {exc}")
        return 2

    try:
        spec = httpx.get(
            target.openapi_url, timeout=config.run.request_timeout
        ).json()
        resolver = EndpointResolver.from_spec(spec)
    except (httpx.RequestError, ValueError, NormalizationError) as exc:
        print(f"ERROR: could not build a resolver from {target.openapi_url}: {exc}")
        return 2

    print(f"Endpoint resolution -- {target.name}")
    print(f"Spec: {target.openapi_url} ({len(resolver.templates)} paths)\n")
    print("Templates, in the order they are tried:")
    for template in resolver.templates:
        print(f"  {template}")
    print()

    # Ad-hoc mode: resolve whatever the user passed on the command line.
    if samples:
        failed = False
        for sample in samples:
            method, _, path = sample.partition(" ")
            if not path:
                method, path = "GET", sample
            key = resolver.key(method, path)
            if key is None:
                failed = True
                print(f"  UNMAPPED  {method.upper():6} {path}")
            else:
                print(f"  ok        {method.upper():6} {path}  ->  {key}")
        return 1 if failed else 0

    # Manifest mode: cross-check every declared test case.
    answer_key = Path(target.ground_truth)
    try:
        manifest = json.loads(answer_key.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: {answer_key}: {exc}")
        return 2

    declared = _manifest_endpoint_keys(manifest)
    cases = manifest.get("test_cases", [])
    if not cases:
        print(f"ERROR: {answer_key} declares no test_cases to check against")
        return 2

    print(f"Cross-checking {len(cases)} test-case paths against the manifest:\n")
    mismatches = 0
    for case in cases:
        case_id = case.get("case_id", "?")
        method = case.get("method", "GET")
        path = case.get("path", "")
        expected = declared.get(case.get("endpoint_id", ""))
        resolved = resolver.key(method, path)

        if resolved is None:
            mismatches += 1
            verdict = "UNMAPPED"
        elif expected is None:
            mismatches += 1
            verdict = "NO SUCH ENDPOINT IN MANIFEST"
        elif resolved != expected:
            mismatches += 1
            verdict = f"MISMATCH (manifest says {expected})"
        else:
            verdict = "OK"

        print(
            f"  {case_id:7} {method.upper():6} {path:44} "
            f"-> {resolved or '(none)':48} {verdict}"
        )

    print()
    if mismatches:
        print(
            f"{len(cases) - mismatches}/{len(cases)} resolved correctly, "
            f"{mismatches} WRONG. The resolver is not safe to score with."
        )
        return 1
    print(
        f"{len(cases)}/{len(cases)} test-case paths resolved to the endpoint "
        f"the manifest declares."
    )
    return 0