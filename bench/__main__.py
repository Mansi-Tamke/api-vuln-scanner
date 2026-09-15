"""Command-line entry point: `python -m bench <command>`.

Later steps add 'tables' and 'charts' alongside these.
"""

from __future__ import annotations

import argparse
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m bench",
        description="Module 4 comparative benchmark harness.",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    check = subcommands.add_parser(
        "check", help="Preflight the benchmark environment before measuring."
    )
    check.add_argument(
        "--config", default=None, help="Path to bench.toml (default: ./bench.toml)"
    )

    resolve = subcommands.add_parser(
        "resolve",
        help="Map concrete request paths to OpenAPI templates, and verify "
        "that mapping against the target's ground-truth manifest.",
    )
    resolve.add_argument(
        "--config", default=None, help="Path to bench.toml (default: ./bench.toml)"
    )
    resolve.add_argument(
        "--target", default="testbed", help="Target name (default: testbed)"
    )
    resolve.add_argument(
        "samples",
        nargs="*",
        help="Optional paths to resolve, e.g. \"GET /vulnerable/documents/103\". "
        "With none given, every test case in the ground truth is cross-checked.",
    )

    run = subcommands.add_parser(
        "run", help="Run one or more tools against a target and score them."
    )
    run.add_argument(
        "--config", default=None, help="Path to bench.toml (default: ./bench.toml)"
    )
    run.add_argument(
        "--target", default="testbed", help="Target name (default: testbed)"
    )
    run.add_argument(
        "--tool",
        action="append",
        dest="tools",
        default=None,
        help="Tool to run; repeat the flag for several. "
        "Default: every enabled tool in bench.toml.",
    )
    run.add_argument(
        "--repeats",
        type=int,
        default=None,
        help="Repeats per tool (default: the [run] repeats value in bench.toml).",
    )

    tables = subcommands.add_parser(
        "tables",
        help="Build the results tables from saved runs and scores.",
    )
    tables.add_argument(
        "--config", default=None, help="Path to bench.toml (default: ./bench.toml)"
    )
    tables.add_argument(
        "--target", default="testbed", help="Target name (default: testbed)"
    )

    charts = subcommands.add_parser(
        "charts",
        help="Build the results figures from saved scores.",
    )
    charts.add_argument(
        "--config", default=None, help="Path to bench.toml (default: ./bench.toml)"
    )
    charts.add_argument(
        "--target", default="testbed", help="Target name (default: testbed)"
    )

    args = parser.parse_args(argv)

    if args.command == "check":
        from bench.check import run_check

        return run_check(args.config)

    if args.command == "resolve":
        from bench.resolve import run_resolve

        return run_resolve(args.config, args.target, args.samples)

    if args.command == "run":
        from bench.runner import run_benchmark

        return run_benchmark(
            args.config, args.tools or [], args.target, args.repeats
        )

    if args.command == "tables":
        from bench.config import BenchConfigError, load_config
        from bench.tables import build_tables

        try:
            config = load_config(args.config)
        except BenchConfigError as exc:
            print(f"ERROR: {exc}")
            return 2
        return build_tables(config.run.output_dir, args.target)

    if args.command == "charts":
        from bench.config import BenchConfigError, load_config

        try:
            config = load_config(args.config)
        except BenchConfigError as exc:
            print(f"ERROR: {exc}")
            return 2
        try:
            from bench.charts import build_charts
        except ImportError:
            print("ERROR: matplotlib is not installed in this environment.")
            print("       python -m pip install -r requirements-bench.txt")
            return 2
        return build_charts(config.run.output_dir, args.target)

    parser.error(f"unknown command {args.command!r}")
    return 2


if __name__ == "__main__":
    sys.exit(main())