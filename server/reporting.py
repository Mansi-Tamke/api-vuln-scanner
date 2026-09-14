"""Turning a stored scan into a document someone can read without this system.

The dashboard needs PostgreSQL, the API, and Node. A report needs a browser.
That difference is the whole point: a finding that can only be seen by
running the tool that found it is not evidence anybody can act on, and a
supervisor, an examiner, or the team that owns the API will all read a file
long before they will run a scanner.

Three rules:

**Built from the database, never from Module 2's original file.** The report
therefore describes what this platform stored and can be regenerated for any
scan, including ones ingested from disk months ago. It also means a report
and the dashboard can never disagree.

**Entirely self-contained.** Styles are inline, there are no images and no
fonts to fetch. A document that needs the network to render correctly is a
web page pretending to be a document, and it will look broken in exactly the
situation it matters -- attached to an email, opened offline, printed.

**Honest about what was not examined.** The coverage section is not an
appendix. A findings list alone invites a reader to treat everything absent
from it as clean, and for the endpoints the scanner declined to probe that
conclusion is unsupported.
"""

from __future__ import annotations

import argparse
import html
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import selectinload

from server.db import session_scope
from server.diffing import untested_endpoints
from server.models import Evaluation, Scan

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

SEVERITY_COLOURS = {
    "critical": "#b91c1c",
    "high": "#c2410c",
    "medium": "#a16207",
    "low": "#0369a1",
    "info": "#525252",
}

STYLES = """
  :root { --ink:#1f2328; --muted:#6b7280; --line:#e5e7eb; --bg:#ffffff; }
  * { box-sizing: border-box; }
  body { font: 14px/1.55 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
         color: var(--ink); background: var(--bg); margin: 0; padding: 40px; }
  .wrap { max-width: 900px; margin: 0 auto; }
  h1 { font-size: 22px; margin: 0 0 4px; }
  h2 { font-size: 15px; text-transform: uppercase; letter-spacing: .06em;
       color: var(--muted); margin: 32px 0 10px; border-bottom: 1px solid var(--line);
       padding-bottom: 6px; }
  h3 { font-size: 15px; margin: 0 0 6px; }
  .sub { color: var(--muted); margin: 0 0 4px; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }
  .tile { border: 1px solid var(--line); border-radius: 6px; padding: 12px; }
  .tile .label { font-size: 11px; text-transform: uppercase; letter-spacing: .05em;
                 color: var(--muted); }
  .tile .value { font-size: 20px; font-weight: 600; margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th { text-align: left; font-size: 11px; text-transform: uppercase;
       letter-spacing: .05em; color: var(--muted); border-bottom: 1px solid var(--line);
       padding: 8px 10px; }
  td { border-bottom: 1px solid var(--line); padding: 8px 10px; vertical-align: top; }
  code, .mono { font-family: "SFMono-Regular", Consolas, "Liberation Mono", monospace;
                font-size: 12px; }
  .pill { display: inline-block; border-radius: 4px; padding: 1px 7px; font-size: 11px;
          color: #fff; font-weight: 600; text-transform: uppercase; letter-spacing: .04em; }
  .finding { border: 1px solid var(--line); border-radius: 6px; padding: 16px;
             margin-bottom: 16px; }
  .rationale { background: #f9fafb; border-left: 3px solid var(--line);
               padding: 10px 12px; margin: 10px 0; }
  .warn { border: 1px solid #fcd34d; background: #fffbeb; border-radius: 6px;
          padding: 12px 14px; }
  .fail { border: 1px solid #fca5a5; background: #fef2f2; border-radius: 6px;
          padding: 12px 14px; }
  .foot { color: var(--muted); font-size: 12px; margin-top: 40px;
          border-top: 1px solid var(--line); padding-top: 12px; }

  /* Print: page breaks where a reader would put them, and no orphaned
     finding headers at the bottom of a page. */
  @page { margin: 18mm; }
  @media print {
    body { padding: 0; }
    h2 { break-after: avoid; }
    .finding, .tile { break-inside: avoid; }
    a { text-decoration: none; color: inherit; }
  }
"""


def esc(value: Any) -> str:
    """Escape for HTML. Every value from the database passes through here.

    Endpoint paths, error strings and response bodies all originate from a
    target this tool does not control. A report that pasted them in raw would
    let a scanned system inject markup into the document describing it.
    """
    return html.escape("" if value is None else str(value), quote=True)


def pill(severity: str) -> str:
    colour = SEVERITY_COLOURS.get(severity, "#525252")
    return f'<span class="pill" style="background:{colour}">{esc(severity)}</span>'


def rate(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def when(moment: datetime | None) -> str:
    return "—" if moment is None else moment.strftime("%d %b %Y, %H:%M UTC")


def _summary_tiles(scan: Scan) -> str:
    counts: dict[str, int] = {}
    for finding in scan.findings:
        key = finding.severity.value
        counts[key] = counts.get(key, 0) + 1

    # Computed here rather than read from the row: the database stores the
    # two timestamps, and the elapsed time is a presentation detail derived
    # from them. A scan that never finished has no duration to report.
    duration = "—"
    if scan.started_at is not None and scan.finished_at is not None:
        duration = f"{(scan.finished_at - scan.started_at).total_seconds():.1f}s"

    tiles = [
        ("Findings", len(scan.findings)),
        ("Endpoints affected", len({f.endpoint_key for f in scan.findings})),
        ("Exchanges recorded", len(scan.evidence)),
        ("Duration", duration),
    ]
    cells = "".join(
        f'<div class="tile"><div class="label">{esc(label)}</div>'
        f'<div class="value">{esc(value)}</div></div>'
        for label, value in tiles
    )

    chips = " ".join(
        f"{pill(severity)} <strong>{counts[severity]}</strong>"
        for severity in SEVERITY_ORDER
        if counts.get(severity)
    )
    chip_row = (
        f'<p style="margin-top:14px">{chips}</p>' if chips
        else '<p style="margin-top:14px" class="sub">No findings reported.</p>'
    )
    return f'<div class="grid">{cells}</div>{chip_row}'


def _policy_block(scan: Scan) -> str:
    return f"""
    <table>
      <tr><th>Setting</th><th>Value</th><th>Effect</th></tr>
      <tr><td class="mono">min_confidence</td><td class="mono">{esc(scan.min_confidence)}</td>
          <td>Candidates below this confidence were recorded as suppressed rather than reported.</td></tr>
      <tr><td class="mono">require_owner_control</td><td class="mono">{esc(scan.require_owner_control)}</td>
          <td>A cross-owner success was rated high confidence only when the owner's own request also succeeded.</td></tr>
      <tr><td class="mono">allow_state_changing</td><td class="mono">{esc(scan.allow_state_changing)}</td>
          <td>{'Destructive operations were probed.' if scan.allow_state_changing
              else 'Destructive operations were NOT probed. Endpoints skipped for this reason are listed under Coverage.'}</td></tr>
    </table>"""


def _observations_table(finding: Any) -> str:
    rows = []
    for observation in finding.observations:
        control = (
            f"{esc(observation.control_actor)} got "
            f"<strong>{esc(observation.control_status)}</strong>"
            if observation.control_actor
            else "—"
        )
        obj = (
            f"{esc(observation.object_id)} (owner {esc(observation.object_owner_id)})"
            if observation.object_id
            else "—"
        )
        rows.append(
            f"<tr><td>{esc(observation.actor)}</td>"
            f"<td>{esc(observation.actor_role)}</td>"
            f'<td class="mono">{esc(observation.method)}</td>'
            f"<td><strong>{esc(observation.status_code)}</strong></td>"
            f"<td>{control}</td>"
            f"<td>{obj}</td>"
            f'<td class="mono">{esc(observation.evidence_ref)}</td></tr>'
        )
    return f"""
    <table>
      <tr><th>Caller</th><th>Role</th><th>Method</th><th>Status</th>
          <th>Control</th><th>Object</th><th>Evidence</th></tr>
      {''.join(rows)}
    </table>"""


def _findings_section(scan: Scan) -> str:
    if not scan.findings:
        return '<p class="sub">This scan reported no findings.</p>'

    ordered = sorted(
        scan.findings,
        key=lambda f: (SEVERITY_ORDER.index(f.severity.value), f.endpoint_key),
    )

    blocks = []
    for finding in ordered:
        blocks.append(f"""
        <div class="finding">
          <h3>{pill(finding.severity.value)} &nbsp;{esc(finding.class_name)}</h3>
          <p class="mono">{esc(finding.endpoint_key)}</p>
          <p class="sub">{esc(finding.owasp_api_id)} · {esc(finding.cwe)} ·
             confidence {esc(finding.confidence.value)} ·
             {len(finding.observations)} supporting exchange(s) ·
             <span class="mono">{esc(finding.finding_ref)}</span></p>
          <div class="rationale">{esc(finding.rationale)}</div>
          <p class="sub">Detection rule:
             <span class="mono">{esc(finding.detection_rule)}</span></p>
          {_observations_table(finding)}
        </div>""")
    return "".join(blocks)


def _coverage_section(scan: Scan) -> str:
    untested = untested_endpoints(scan)
    if not untested:
        return '<p class="sub">Every candidate endpoint was probed.</p>'

    rows = "".join(
        f'<tr><td class="mono">{esc(endpoint)}</td><td>{esc(reason)}</td></tr>'
        for endpoint, reason in sorted(untested.items())
    )
    return f"""
    <div class="warn">
      <strong>{len(untested)} endpoint(s) were not examined by this scan.</strong>
      Their absence from the findings above is not evidence that they are sound.
    </div>
    <table style="margin-top:12px">
      <tr><th>Endpoint</th><th>Reason given by the scanner</th></tr>
      {rows}
    </table>"""


def _accuracy_section(evaluation: Evaluation | None) -> str:
    if evaluation is None:
        return (
            '<p class="sub">This scan was not scored against a ground-truth '
            "manifest.</p>"
        )

    def row(label: str, tp: int, fp: int, tn: int, fn: int,
            precision: float | None, recall: float | None) -> str:
        f1 = (
            None if precision is None or recall is None or precision + recall == 0
            else 2 * precision * recall / (precision + recall)
        )
        return (
            f"<tr><td>{esc(label)}</td><td>{tp}</td><td>{fp}</td><td>{tn}</td>"
            f"<td>{fn}</td><td>{rate(precision)}</td><td>{rate(recall)}</td>"
            f"<td>{rate(f1)}</td></tr>"
        )

    return f"""
    <table>
      <tr><th>Basis</th><th>TP</th><th>FP</th><th>TN</th><th>FN</th>
          <th>Precision</th><th>Recall</th><th>F1</th></tr>
      {row("As run", evaluation.as_run_true_positives,
           evaluation.as_run_false_positives, evaluation.as_run_true_negatives,
           evaluation.as_run_false_negatives, evaluation.as_run_precision,
           evaluation.as_run_recall)}
      {row("Detection only", evaluation.detection_only_true_positives,
           evaluation.detection_only_false_positives,
           evaluation.detection_only_true_negatives,
           evaluation.detection_only_false_negatives,
           evaluation.detection_only_precision,
           evaluation.detection_only_recall)}
    </table>
    <p class="sub" style="margin-top:10px">
      <strong>As run</strong> counts every endpoint the manifest labels, so one this
      scan was not permitted to probe counts against recall.
      <strong>Detection only</strong> counts just the endpoints it reached, and
      measures the detection logic rather than the policy it ran under. Scored
      against manifest version {esc(evaluation.manifest_version)}.
    </p>"""


def build_html(scan: Scan, evaluation: Evaluation | None) -> str:
    """Render one scan as a complete, self-contained HTML document."""
    failed = scan.status.value == "failed"

    banner = ""
    if failed:
        banner = f"""
        <div class="fail">
          <strong>This scan did not complete.</strong>
          <p class="mono" style="margin:6px 0 0">{esc(scan.error)}</p>
          <p style="margin:8px 0 0">It reported nothing because it never reached
          the target. That is not the same as finding nothing.</p>
        </div>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Authorization scan #{scan.id} — {esc(scan.target.base_url)}</title>
<style>{STYLES}</style>
</head>
<body>
<div class="wrap">

  <h1>API Authorization Scan Report</h1>
  <p class="sub">{esc(scan.target.base_url)} · scan #{scan.id} ·
     {when(scan.generated_at)}</p>
  <p class="sub">Broken Object Level Authorization (API1:2023) and Broken
     Function Level Authorization (API5:2023)</p>

  {banner}

  <h2>Summary</h2>
  {_summary_tiles(scan)}

  <h2>Detection policy</h2>
  <p class="sub">What this scan was configured to do, and what it was not
     permitted to do. Finding counts are only comparable between scans run
     under the same policy.</p>
  {_policy_block(scan)}

  <h2>Findings</h2>
  {_findings_section(scan)}

  <h2>Coverage — what was not tested</h2>
  {_coverage_section(scan)}

  <h2>Accuracy against ground truth</h2>
  {_accuracy_section(evaluation)}

  <div class="foot">
    Generated {when(datetime.now(timezone.utc))} by api-vuln-scanner
    {esc(scan.scanner_version or "")} · platform report from stored scan #{scan.id} ·
    every finding above traces to a recorded HTTP exchange by its evidence
    reference. Credentials were redacted at capture time and are not held by
    this system.
  </div>

</div>
</body>
</html>"""


def render_scan(scan_id: int) -> str:
    """Load one scan and render it. Raises LookupError if it does not exist."""
    with session_scope() as session:
        scan = session.get(
            Scan,
            scan_id,
            options=[
                selectinload(Scan.findings),
                selectinload(Scan.evidence),
                selectinload(Scan.evaluations),
            ],
        )
        if scan is None:
            raise LookupError(f"no scan with id {scan_id}")

        # Observations are loaded lazily per finding; touching them inside the
        # session is deliberate, so the template never triggers a query after
        # the session has closed.
        for finding in scan.findings:
            _ = len(finding.observations)

        evaluation = scan.evaluations[0] if scan.evaluations else None
        return build_html(scan, evaluation)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="server.reporting",
        description="Render a stored scan as a self-contained HTML report.",
    )
    parser.add_argument("scan_id", type=int)
    parser.add_argument(
        "-o", "--output", default=None,
        help="Where to write it (default: results/report-scan-<id>.html).",
    )
    args = parser.parse_args(argv)

    try:
        document = render_scan(args.scan_id)
    except LookupError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    destination = Path(
        args.output or f"results/report-scan-{args.scan_id}.html"
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(document, encoding="utf-8")
    print(f"wrote {destination} ({destination.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())