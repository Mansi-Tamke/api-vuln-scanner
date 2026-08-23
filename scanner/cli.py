"""Command-line interface for the scanner engine."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from scanner import __version__
from scanner.config import ConfigError, ScannerConfig, load_config
from scanner.evidence import EvidenceLog
from scanner.http_client import HttpClient, HttpResult

DEFAULT_CONFIG = "scanner.toml"

EXIT_OK = 0
EXIT_CONFIG_ERROR = 2
EXIT_TARGET_UNREACHABLE = 3


def cmd_check_config(args: argparse.Namespace) -> int:
    """Load the configuration file and print a human-readable summary."""
    config = load_config(args.config)
    print_summary(config)
    return EXIT_OK


def cmd_probe(args: argparse.Namespace) -> int:
    """Send a single request to the target to confirm connectivity."""
    config = load_config(args.config)
    url = config.target.url(args.path)

    with EvidenceLog.create(config.scan.output_dir, prefix="probe") as evidence:
        with HttpClient(config.scan, evidence) as client:
            result = client.get(url, label="probe")
        print_probe_result(result, evidence)

    return EXIT_OK if result.reached_target else EXIT_TARGET_UNREACHABLE


def print_summary(config: ScannerConfig) -> None:
    """Print the resolved configuration so the operator can sanity-check it."""
    print(f"scanner {__version__} - configuration OK")
    print(f"  Config file : {config.source_path}")
    print(f"  Target      : {config.target.base_url}")
    print(f"  OpenAPI     : {config.target.openapi_url}")
    print(f"  Login       : {config.target.login_url}")
    print(f"  Timeout     : {config.scan.request_timeout}s")
    print(f"  Delay       : {config.scan.delay_between_requests}s")
    print(f"  Retries     : {config.scan.max_retries}")
    print(f"  Output dir  : {config.scan.output_dir}")
    print(f"  Identities  : {len(config.identities)}")
    for identity in config.identities:
        print(f"    - {identity.name} (role={identity.role}, user_id={identity.user_id})")


def print_probe_result(result: HttpResult, evidence: EvidenceLog) -> None:
    """Print the outcome of a single probe."""
    print(f"probe {result.method} {result.url}")
    if result.reached_target:
        print(f"  Status       : {result.status_code}")
    else:
        print("  Status       : unreachable")
        print(f"  Error        : {result.error}")
    print(f"  Time         : {result.elapsed_ms:.1f} ms")
    print(f"  Attempts     : {result.attempts}")
    print(f"  Body bytes   : {len(result.body)}")
    print(f"  Evidence id  : {result.evidence_id}")
    print(f"  Evidence log : {evidence.path}")


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser and its subcommands."""
    parser = argparse.ArgumentParser(
        prog="scanner",
        description=(
            "Automated API vulnerability scanner for broken-authorization "
            "logic flaws (BOLA / BFLA)."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"scanner {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser(
        "check-config",
        help="Validate the configuration file and print a summary.",
    )
    check.add_argument(
        "-c",
        "--config",
        default=DEFAULT_CONFIG,
        help=f"Path to the TOML configuration file (default: {DEFAULT_CONFIG}).",
    )
    check.set_defaults(handler=cmd_check_config)

    probe = subparsers.add_parser(
        "probe",
        help="Send one request to the target and record it as evidence.",
    )
    probe.add_argument(
        "-c",
        "--config",
        default=DEFAULT_CONFIG,
        help=f"Path to the TOML configuration file (default: {DEFAULT_CONFIG}).",
    )
    probe.add_argument(
        "-p",
        "--path",
        default="/health",
        help="Path on the target to request (default: /health).",
    )
    probe.set_defaults(handler=cmd_probe)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point. Returns a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR


if __name__ == "__main__":
    raise SystemExit(main())