"""Module 1 acceptance test.

Replays every case in ground_truth.json against a running testbed and
compares the observed HTTP status to the expected one. Exit code 0 means
the testbed matches its own manifest and is safe to use as a measurement
baseline in Module 2.

Usage:  python verify_testbed.py
"""

import json
import sys
import urllib.error
import urllib.request

MANIFEST_PATH = "ground_truth.json"


def request(method: str, url: str, token: str | None = None, body: dict | None = None) -> int:
    """Send one request and return only the HTTP status code."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")

    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code


def login(base_url: str, username: str, password: str) -> str:
    """Obtain a bearer token for one identity."""
    req = urllib.request.Request(
        f"{base_url}/auth/login",
        data=json.dumps({"username": username, "password": password}).encode(),
        method="POST",
    )
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=10) as response:
        return json.load(response)["access_token"]


def main() -> int:
    with open(MANIFEST_PATH, encoding="utf-8") as handle:
        manifest = json.load(handle)

    base_url = manifest["testbed"]["base_url"]

    if request("GET", f"{base_url}/health") != 200:
        print(f"FAIL: testbed not reachable at {base_url}")
        return 1

    tokens = {
        identity["username"]: login(base_url, identity["username"], identity["password"])
        for identity in manifest["identities"]
    }
    tokens["anonymous"] = None

    passed = 0
    failures: list[str] = []

    for case in manifest["test_cases"]:
        observed = request(
            case["method"],
            f"{base_url}{case['path']}",
            tokens[case["actor"]],
        )
        expected = case["expected_status"]

        if observed == expected:
            passed += 1
            print(f"PASS  {case['case_id']}  {case['actor']:<9} {case['method']:<6} "
                  f"{case['path']:<42} {observed}")
        else:
            line = (f"FAIL  {case['case_id']}  {case['actor']:<9} {case['method']:<6} "
                    f"{case['path']:<42} expected {expected}, got {observed}")
            failures.append(line)
            print(line)

    total = len(manifest["test_cases"])
    print(f"\n{passed}/{total} cases passed.")

    if failures:
        print("\nTestbed does NOT match its manifest. Resolve before starting Module 2.")
        return 1

    print("Testbed matches ground truth. Module 1 acceptance criteria met.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
    