"""Command-line interface for the scanner engine."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from scanner import __version__
from scanner.auth import AuthManager, AuthResult, Session
from scanner.config import ConfigError, ScannerConfig, load_config
from scanner.corpus import (
    FunctionCorpus,
    ObjectCorpus,
    discover_functions,
    discover_objects,
)
from scanner.discovery import DiscoveryError, fetch_inventory
from scanner.engines import bfla, bola
from scanner.evaluate import (
    EvaluationError,
    build_evaluation,
    evaluation_path_for,
    latest_report,
    load_json,
    write_evaluation,
)
from scanner.evidence import EvidenceLog
from scanner.http_client import HttpClient, HttpResult
from scanner.report import build_report, write_report
from scanner.spec import Inventory, Operation

DEFAULT_CONFIG = "scanner.toml"

EXIT_OK = 0
EXIT_FINDINGS_PRESENT = 1
EXIT_CONFIG_ERROR = 2
EXIT_TARGET_UNREACHABLE = 3
EXIT_AUTH_FAILED = 4
EXIT_DISCOVERY_FAILED = 5
EXIT_NO_OBJECTS = 6
EXIT_EVALUATION_FAILED = 7


def add_config_argument(parser: argparse.ArgumentParser) -> None:
    """Attach the shared --config option to a subcommand parser."""
    parser.add_argument(
        "-c",
        "--config",
        default=DEFAULT_CONFIG,
        help=f"Path to the TOML configuration file (default: {DEFAULT_CONFIG}).",
    )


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


def cmd_login(args: argparse.Namespace) -> int:
    """Authenticate every configured identity and report the outcome."""
    config = load_config(args.config)

    with EvidenceLog.create(config.scan.output_dir, prefix="login") as evidence:
        with HttpClient(config.scan, evidence) as client:
            manager = AuthManager(config, client)
            result = manager.login_all()
            anonymous_status = manager.check_anonymous()
        print_login_result(config, result, anonymous_status, evidence)

    return EXIT_OK if result.ok else EXIT_AUTH_FAILED


def cmd_inventory(args: argparse.Namespace) -> int:
    """Discover the target's attack surface from its OpenAPI specification."""
    config = load_config(args.config)

    with EvidenceLog.create(config.scan.output_dir, prefix="inventory") as evidence:
        with HttpClient(config.scan, evidence) as client:
            try:
                inventory = fetch_inventory(config, client)
            except DiscoveryError as exc:
                print(f"Discovery error: {exc}", file=sys.stderr)
                return EXIT_DISCOVERY_FAILED
        print_inventory(inventory, evidence, verbose=args.verbose)

    return EXIT_OK


def cmd_discover(args: argparse.Namespace) -> int:
    """Map which objects exist on the target and who owns each one."""
    config = load_config(args.config)

    with EvidenceLog.create(config.scan.output_dir, prefix="discover") as evidence:
        with HttpClient(config.scan, evidence) as client:
            auth_result = AuthManager(config, client).login_all()
            if not auth_result.ok:
                _print_auth_failures(auth_result)
                return EXIT_AUTH_FAILED

            try:
                inventory = fetch_inventory(config, client)
            except DiscoveryError as exc:
                print(f"Discovery error: {exc}", file=sys.stderr)
                return EXIT_DISCOVERY_FAILED

            corpus = discover_objects(config, client, inventory, auth_result.sessions)

        print_corpus(config, auth_result.sessions, corpus, evidence, args.verbose)

    return EXIT_OK if corpus.objects else EXIT_NO_OBJECTS


def cmd_scan_bola(args: argparse.Namespace) -> int:
    """Discover objects, then evaluate them for object-level authorization flaws."""
    config = load_config(args.config)

    with EvidenceLog.create(config.scan.output_dir, prefix="bola") as evidence:
        with HttpClient(config.scan, evidence) as client:
            auth_result = AuthManager(config, client).login_all()
            if not auth_result.ok:
                _print_auth_failures(auth_result)
                return EXIT_AUTH_FAILED

            try:
                inventory = fetch_inventory(config, client)
            except DiscoveryError as exc:
                print(f"Discovery error: {exc}", file=sys.stderr)
                return EXIT_DISCOVERY_FAILED

            corpus = discover_objects(config, client, inventory, auth_result.sessions)

        result = bola.detect(config, inventory, corpus)
        print_bola_result(config, corpus, result, evidence)

    return EXIT_FINDINGS_PRESENT if result.findings else EXIT_OK


def cmd_scan_bfla(args: argparse.Namespace) -> int:
    """Invoke privileged functions as each identity and evaluate the results."""
    config = load_config(args.config)

    with EvidenceLog.create(config.scan.output_dir, prefix="bfla") as evidence:
        with HttpClient(config.scan, evidence) as client:
            auth_result = AuthManager(config, client).login_all()
            if not auth_result.ok:
                _print_auth_failures(auth_result)
                return EXIT_AUTH_FAILED

            try:
                inventory = fetch_inventory(config, client)
            except DiscoveryError as exc:
                print(f"Discovery error: {exc}", file=sys.stderr)
                return EXIT_DISCOVERY_FAILED

            # Object discovery supplies a real identifier for privileged
            # operations that address an object, so that a refusal reflects the
            # caller's role rather than a missing object.
            objects = discover_objects(config, client, inventory, auth_result.sessions)
            known_id = objects.objects[0].object_id if objects.objects else None

            corpus = discover_functions(
                config, client, inventory, auth_result.sessions, known_id
            )

        result = bfla.detect(config, inventory, corpus)
        print_bfla_result(config, corpus, result, evidence)

    return EXIT_FINDINGS_PRESENT if result.findings else EXIT_OK


def cmd_scan(args: argparse.Namespace) -> int:
    """Run both engines in one pass and write a machine-readable report.

    The single-engine commands stay useful while developing one detector.
    This command is what a scheduled run, a CI job, or the Module 3 dashboard
    invokes: both engines share one authenticated session and one evidence
    log, so the report and the evidence backing it describe the same moment
    in time. Object discovery also runs once and feeds both engines, which
    removes a duplicated pass over the target.
    """
    config = load_config(args.config)

    with EvidenceLog.create(config.scan.output_dir, prefix="scan") as evidence:
        with HttpClient(config.scan, evidence) as client:
            auth_result = AuthManager(config, client).login_all()
            if not auth_result.ok:
                _print_auth_failures(auth_result)
                return EXIT_AUTH_FAILED

            try:
                inventory = fetch_inventory(config, client)
            except DiscoveryError as exc:
                print(f"Discovery error: {exc}", file=sys.stderr)
                return EXIT_DISCOVERY_FAILED

            objects = discover_objects(
                config, client, inventory, auth_result.sessions
            )
            known_id = objects.objects[0].object_id if objects.objects else None
            functions = discover_functions(
                config, client, inventory, auth_result.sessions, known_id
            )

        bola_result = bola.detect(config, inventory, objects)
        bfla_result = bfla.detect(config, inventory, functions)

        document = build_report(config, bola_result, bfla_result, evidence.path)
        destination = write_report(document, config.scan.output_dir, args.output)

        print_scan_result(
            config,
            objects,
            functions,
            bola_result,
            bfla_result,
            evidence,
            destination,
        )

    return (
        EXIT_FINDINGS_PRESENT
        if bola_result.findings or bfla_result.findings
        else EXIT_OK
    )


def cmd_evaluate(args: argparse.Namespace) -> int:
    """Score a scan report against the ground-truth manifest.

    The report is scored, never re-run: measurement reads the same artefact a
    reader of the report would read, so a number quoted in the dissertation
    can always be traced back to a file on disk and, through its evidence
    identifiers, to the raw HTTP exchange that produced it.
    """
    config = load_config(args.config)

    try:
        report_file = (
            Path(args.report)
            if args.report
            else latest_report(config.scan.output_dir)
        )
        manifest = load_json(Path(args.ground_truth))
        report = load_json(report_file)
        document = build_evaluation(manifest, report, report_file)
    except EvaluationError as exc:
        print(f"Evaluation error: {exc}", file=sys.stderr)
        return EXIT_EVALUATION_FAILED

    destination = (
        Path(args.output) if args.output else evaluation_path_for(report_file)
    )
    written = write_evaluation(document, destination)
    print_evaluation(document, report_file, written)
    return EXIT_OK


def _print_auth_failures(auth_result: AuthResult) -> None:
    for failure in auth_result.failures:
        print(
            f"Authentication error: {failure.identity.name}: {failure.reason}",
            file=sys.stderr,
        )


def print_summary(config: ScannerConfig) -> None:
    """Print the resolved configuration so the operator can sanity-check it."""
    print(f"scanner {__version__} - configuration OK")
    print(f"  Config file : {config.source_path}")
    print(f"  Target      : {config.target.base_url}")
    print(f"  OpenAPI     : {config.target.openapi_url}")
    print(f"  Login       : {config.target.login_url}")
    print(
        f"  Credentials : {config.auth.username_field} / {config.auth.password_field}"
    )
    print(f"  Token field : {config.auth.token_field}")
    print(f"  Auth header : {config.auth.header_name}: {config.auth.header_template}")
    print(f"  Verify path : {config.auth.verify_path or '(not set)'}")
    print(f"  Probe ids   : {config.corpus.probe_range_label}")
    print(f"  Owner fields: {', '.join(config.corpus.owner_fields)}")
    print(f"  State-changing probes : {config.corpus.allow_state_changing}")
    print(f"  Min confidence : {config.detection.min_confidence}")
    print(f"  Require owner control : {config.detection.require_owner_control}")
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


def print_login_result(
    config: ScannerConfig,
    result: AuthResult,
    anonymous_status: int | None,
    evidence: EvidenceLog,
) -> None:
    """Print one line per identity, then the anonymous control result.

    Token characters are never printed, only their length.
    """
    print(f"login POST {config.target.login_url}")

    failures_by_name = {failure.identity.name: failure for failure in result.failures}

    for identity in config.identities:
        session = result.sessions.get(identity.name)
        if session is None:
            failure = failures_by_name[identity.name]
            print(
                f"  [FAIL] {identity.name} (role={identity.role}) "
                f"{failure.reason} [evidence={failure.evidence_id}]"
            )
            continue

        if session.verified is None:
            state = "token acquired, not verified"
        elif session.verified:
            state = f"token verified (HTTP {session.verify_status})"
        else:
            state = f"TOKEN REJECTED (HTTP {session.verify_status})"

        observed = ""
        if session.observed_user_id is not None:
            observed = (
                f", target says id={session.observed_user_id}"
                f" role={session.observed_role or 'unknown'}"
            )

        print(
            f"  [ok]   {identity.name} (role={identity.role}) "
            f"{state}, {len(session.token)} chars{observed} "
            f"[evidence={session.login_evidence_id}]"
        )

    for name, problem in result.mismatches:
        print(f"  [WARN] {name}: {problem}")

    if anonymous_status is None:
        print("  Anonymous control : skipped (no verify_path configured)")
    elif anonymous_status in (401, 403):
        print(f"  Anonymous control : HTTP {anonymous_status} (correctly refused)")
    else:
        print(
            f"  Anonymous control : HTTP {anonymous_status} "
            "(UNEXPECTED - endpoint may not require authentication)"
        )

    print(f"  Sessions     : {len(result.sessions)}/{len(config.identities)}")
    print(f"  Evidence log : {evidence.path}")


def _print_operation(operation: Operation, verbose: bool, show_ids: bool) -> None:
    """Print one operation line, with optional heuristic audit detail."""
    marks: list[str] = []
    if operation.bola_candidate and operation.bfla_candidate:
        marks.append(f"both, primary={operation.primary_class}")
    if operation.is_state_changing:
        marks.append("state-changing")

    detail = ""
    if show_ids and operation.object_id_params:
        detail = "  ids=" + ", ".join(
            param.name for param in operation.object_id_params
        )
    suffix = f"  [{'; '.join(marks)}]" if marks else ""

    print(f"    {operation.key}{detail}{suffix}")

    if not verbose:
        return
    for name, rule in operation.id_heuristics.items():
        print(f"        object-id '{name}': matched by {rule}")
    for rule, value in operation.privilege_signals.items():
        print(f"        privilege: {rule} = {value}")


def print_inventory(
    inventory: Inventory, evidence: EvidenceLog, verbose: bool = False
) -> None:
    """Print the discovered operations grouped by which engine will test them."""
    print(f"inventory {inventory.title} v{inventory.version}")
    print(f"  Paths            : {len(inventory.paths())}")
    print(f"  Operations       : {len(inventory.operations)}")
    print(f"  BOLA candidates  : {len(inventory.bola_candidates)}")
    print(f"  BFLA candidates  : {len(inventory.bfla_candidates)}")
    print(f"  Both classes     : {len(inventory.dual_candidates)}")
    print(f"  Not tested       : {len(inventory.excluded)}")

    print("\n  BOLA candidates (authenticated, addresses a specific object):")
    if not inventory.bola_candidates:
        print("    (none)")
    for operation in inventory.bola_candidates:
        _print_operation(operation, verbose, show_ids=True)

    print("\n  BFLA candidates (authenticated, declares a privileged function):")
    if not inventory.bfla_candidates:
        print("    (none)")
    for operation in inventory.bfla_candidates:
        _print_operation(operation, verbose, show_ids=False)

    print("\n  Not tested (reason stated; each is a potential false negative):")
    if not inventory.excluded:
        print("    (none)")
    for operation in inventory.excluded:
        print(f"    {operation.key}  - {operation.excluded_reason}")

    print(f"\n  Evidence log : {evidence.path}")


def print_corpus(
    config: ScannerConfig,
    sessions: dict[str, Session],
    corpus: ObjectCorpus,
    evidence: EvidenceLog,
    verbose: bool = False,
) -> None:
    """Print the discovered objects, their owners, and who could reach them."""
    owner_names = {session.user_id: session.name for session in sessions.values()}

    print("discover object corpus")
    print(f"  Operations probed : {len(corpus.operations_probed)} (read-only)")
    for key in corpus.operations_probed:
        print(f"      {key}")
    print(f"  Candidate ids     : {config.corpus.probe_range_label}")
    print(f"  Requests sent     : {corpus.request_count}")
    print(f"  Owner field       : {corpus.owner_field or 'NOT FOUND'}")
    print(f"  Objects found     : {len(corpus.objects)}")

    if corpus.owner_field is None and corpus.sample_body_fields:
        print(
            "  [WARN] no configured owner field matched. Fields seen in a "
            f"response body: {', '.join(corpus.sample_body_fields)}"
        )

    for param_name in corpus.param_names():
        print(f"\n  {param_name}:")
        for obj in corpus.for_param(param_name):
            if obj.owner_id is None:
                owner = "owner=unknown"
            else:
                label = owner_names.get(obj.owner_id)
                owner = f"owner={obj.owner_id}" + (f" ({label})" if label else "")
            reachable = ", ".join(obj.accessible_by) or "nobody"
            print(f"    {obj.object_id}  {owner}  reached by: {reachable}")

    if corpus.conflicts:
        print("\n  [WARN] conflicting ownership claims:")
        for conflict in corpus.conflicts:
            print(f"    {conflict}")
    else:
        print("\n  Ownership conflicts : none")

    if verbose:
        print("\n  Per-operation status matrix:")
        for operation_key in corpus.operations_probed:
            print(f"    {operation_key}")
            rows: dict[str, dict[str, int | None]] = {}
            for probe in corpus.probes:
                if probe.operation_key != operation_key:
                    continue
                rows.setdefault(probe.object_id, {})[probe.identity] = probe.status_code
            for object_id in sorted(rows, key=lambda value: (len(value), value)):
                cells = " ".join(
                    f"{name}={rows[object_id].get(name, '-')}"
                    for name in sorted(rows[object_id])
                )
                print(f"      {object_id}: {cells}")

    print(f"\n  Evidence log : {evidence.path}")


def _print_finding(finding, show_objects: bool) -> None:
    """Print one finding and up to four of its supporting observations."""
    print(f"\n  [{finding.severity.value.upper()}] {finding.finding_id}")
    print(f"    Endpoint   : {finding.endpoint_key}")
    print(
        f"    Class      : {finding.vulnerability_class.value} "
        f"({finding.owasp_api_id}, {finding.cwe})"
    )
    print(f"    Confidence : {finding.confidence.value}")
    print(f"    Rule       : {finding.detection_rule}")
    print(f"    Why        : {finding.rationale}")
    print(f"    Occurrences: {len(finding.observations)}")

    for observation in finding.observations[:4]:
        control = ""
        if observation.control_actor is not None:
            control = (
                f" [control: {observation.control_actor} "
                f"got {observation.control_status}]"
            )
        if show_objects:
            detail = (
                f"-> object {observation.object_id} "
                f"owned by {observation.object_owner_id}"
            )
        else:
            detail = f"(role {observation.actor_role}) -> {observation.method}"
        print(
            f"      - {observation.actor} (user {observation.actor_user_id}) "
            f"{detail}: HTTP {observation.status_code}{control} "
            f"[{observation.evidence_id}]"
        )
    if len(finding.observations) > 4:
        print(f"      ... and {len(finding.observations) - 4} more")


def print_bola_result(
    config: ScannerConfig,
    corpus: ObjectCorpus,
    result: bola.BolaResult,
    evidence: EvidenceLog,
) -> None:
    """Print BOLA findings, their evidence, and any suppressed candidates."""
    print("scan-bola  Broken Object Level Authorization")
    print(f"  Requests sent      : {corpus.request_count}")
    print(f"  Objects known      : {len(corpus.objects)}")
    print(f"  Legitimate accesses skipped : {result.skipped_self_access}")
    print(f"  Violations considered       : {result.considered}")
    print(f"  Findings reported  : {len(result.findings)}")
    print(f"  Minimum confidence : {config.detection.min_confidence}")

    for finding in result.findings:
        _print_finding(finding, show_objects=True)

    if result.suppressed:
        print("\n  Suppressed candidates (below threshold, not reported):")
        for item in result.suppressed:
            print(
                f"    {item.endpoint_key} object {item.object_id} "
                f"as {item.actor}: {item.reason}"
            )

    print(f"\n  Evidence log : {evidence.path}")


def print_bfla_result(
    config: ScannerConfig,
    corpus: FunctionCorpus,
    result: bfla.BflaResult,
    evidence: EvidenceLog,
) -> None:
    """Print BFLA findings, verified controls, and untested operations."""
    print("scan-bfla  Broken Function Level Authorization")
    print(f"  Functions probed   : {len(corpus.operations_probed)}")
    print(f"  Invocations sent   : {corpus.request_count}")
    print(f"  Privileged callers skipped : {result.skipped_privileged_callers}")
    print(f"  Violations considered      : {result.considered}")
    print(f"  Findings reported  : {len(result.findings)}")
    print(f"  State-changing probes permitted : {config.corpus.allow_state_changing}")

    for finding in result.findings:
        _print_finding(finding, show_objects=False)

    if result.verified_controls:
        print("\n  Verified controls (tested and correctly refused):")
        for control in result.verified_controls:
            statuses = ", ".join(str(code) for code in control.refusal_statuses)
            actors = ", ".join(control.refused_actors)
            print(f"    {control.endpoint_key}")
            print(f"      refused {actors} with HTTP {statuses}")
            print(f"      evidence: {', '.join(control.evidence_ids)}")

    if result.suppressed:
        print("\n  Suppressed candidates (below threshold, not reported):")
        for item in result.suppressed:
            print(f"    {item.endpoint_key} as {item.actor}: {item.reason}")

    if result.untested:
        print("\n  NOT TESTED (each is a guaranteed false negative):")
        for operation_key, reason in result.untested:
            print(f"    {operation_key}")
            print(f"      {reason}")

    print(f"\n  Evidence log : {evidence.path}")


def print_scan_result(
    config: ScannerConfig,
    objects: ObjectCorpus,
    functions: FunctionCorpus,
    bola_result: bola.BolaResult,
    bfla_result: bfla.BflaResult,
    evidence: EvidenceLog,
    report_file: Path,
) -> None:
    """Print a combined summary of both engines and where the report landed.

    Suppressed candidates, verified controls, and untested operations are
    counted here rather than listed: the report file carries the detail, and
    the point of the terminal summary is to show that none of the three is
    silently zero.
    """
    findings = bola_result.findings + bfla_result.findings
    suppressed = len(bola_result.suppressed) + len(bfla_result.suppressed)

    print("scan  Combined authorization scan")
    print(f"  Target             : {config.target.base_url}")
    print(
        f"  Requests sent      : "
        f"{objects.request_count + functions.request_count}"
    )
    print(f"  Objects known      : {len(objects.objects)}")
    print(f"  Functions probed   : {len(functions.operations_probed)}")
    print(f"  Minimum confidence : {config.detection.min_confidence}")
    print(
        f"  Findings reported  : {len(findings)} "
        f"(BOLA {len(bola_result.findings)}, BFLA {len(bfla_result.findings)})"
    )

    for finding in bola_result.findings:
        _print_finding(finding, show_objects=True)
    for finding in bfla_result.findings:
        _print_finding(finding, show_objects=False)

    print(f"\n  Suppressed candidates : {suppressed}")
    print(f"  Verified controls     : {len(bfla_result.verified_controls)}")
    print(f"  Untested operations   : {len(bfla_result.untested)}")

    print(f"\n  Evidence log : {evidence.path}")
    print(f"  Report       : {report_file}")


def _format_rate(value: float | None) -> str:
    """Render a rate, keeping 'undefined' distinct from 'zero'.

    A precision of 0.0 means every finding was wrong. An undefined precision
    means there were no findings to be right or wrong about. Printing the
    second as the first would be a different and false claim.
    """
    return "n/a" if value is None else f"{value:.3f}"


def print_evaluation(
    document: dict,
    report_file: Path,
    evaluation_file: Path,
) -> None:
    """Print each endpoint's outcome, then both sets of rates."""
    print("evaluate  Accuracy against the ground-truth manifest")
    print(f"  Target        : {document.get('target')}")
    print(f"  Report        : {report_file}")
    print(f"  Manifest ver. : {document.get('manifest_version')}")

    print("\n  Per-endpoint outcomes:")
    for entry in document["endpoints"]:
        marker = "!" if entry["outcome"] in ("FP", "FN") else " "
        print(f"   {marker} {entry['outcome']:<9}{entry['endpoint_key']}")
        print(f"       {entry['label']}: {entry['note']}")

    for section, title in (
        ("as_run", "As run (every labelled endpoint counts)"),
        ("detection_only", "Detection only (endpoints actually probed)"),
    ):
        scores = document[section]
        print(f"\n  {title}")
        print(
            f"    TP {scores['true_positives']}  "
            f"FP {scores['false_positives']}  "
            f"TN {scores['true_negatives']}  "
            f"FN {scores['false_negatives']}"
        )
        print(
            f"    precision {_format_rate(scores['precision'])}   "
            f"recall {_format_rate(scores['recall'])}   "
            f"F1 {_format_rate(scores['f1'])}"
        )

    print(f"\n  Evaluation written to : {evaluation_file}")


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
    add_config_argument(check)
    check.set_defaults(handler=cmd_check_config)

    probe = subparsers.add_parser(
        "probe",
        help="Send one request to the target and record it as evidence.",
    )
    add_config_argument(probe)
    probe.add_argument(
        "-p",
        "--path",
        default="/health",
        help="Path on the target to request (default: /health).",
    )
    probe.set_defaults(handler=cmd_probe)

    login = subparsers.add_parser(
        "login",
        help="Authenticate every configured identity and verify the tokens.",
    )
    add_config_argument(login)
    login.set_defaults(handler=cmd_login)

    inventory = subparsers.add_parser(
        "inventory",
        help="Discover the target's operations from its OpenAPI specification.",
    )
    add_config_argument(inventory)
    inventory.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show which heuristics classified each operation.",
    )
    inventory.set_defaults(handler=cmd_inventory)

    discover = subparsers.add_parser(
        "discover",
        help="Map which objects exist and who owns them, using read-only probes.",
    )
    add_config_argument(discover)
    discover.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show the full per-operation status matrix.",
    )
    discover.set_defaults(handler=cmd_discover)

    scan_bola = subparsers.add_parser(
        "scan-bola",
        help="Test object-addressing endpoints for object-level authorization flaws.",
    )
    add_config_argument(scan_bola)
    scan_bola.set_defaults(handler=cmd_scan_bola)

    scan_bfla = subparsers.add_parser(
        "scan-bfla",
        help="Test privileged functions for function-level authorization flaws.",
    )
    add_config_argument(scan_bfla)
    scan_bfla.set_defaults(handler=cmd_scan_bfla)

    scan = subparsers.add_parser(
        "scan",
        help="Run both engines in one pass and write a JSON report.",
    )
    add_config_argument(scan)
    scan.add_argument(
        "-o",
        "--output",
        default=None,
        help=(
            "Write the report to this path instead of a timestamped file "
            "in the configured output directory."
        ),
    )
    scan.set_defaults(handler=cmd_scan)

    evaluate = subparsers.add_parser(
        "evaluate",
        help="Score a scan report against the ground-truth manifest.",
    )
    add_config_argument(evaluate)
    evaluate.add_argument(
        "-r",
        "--report",
        default=None,
        help="Report to score (default: the most recent in the output directory).",
    )
    evaluate.add_argument(
        "-g",
        "--ground-truth",
        default="ground_truth.json",
        help="Path to the ground-truth manifest (default: ground_truth.json).",
    )
    evaluate.add_argument(
        "-o",
        "--output",
        default=None,
        help="Where to write the evaluation (default: beside the report).",
    )
    evaluate.set_defaults(handler=cmd_evaluate)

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