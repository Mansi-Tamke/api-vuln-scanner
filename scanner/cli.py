"""Command-line interface for the scanner engine."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from scanner import __version__
from scanner.config import ConfigError, ScannerConfig, load_config

DEFAULT_CONFIG = "scanner.toml"

EXIT_OK = 0
EXIT_CONFIG_ERROR = 2


def cmd_check_config(args: argparse.Namespace) -> int:
    """Load the configuration file and print a human-readable summary."""
    config = load_config(args.config)
    print_summary(config)
    return EXIT_OK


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