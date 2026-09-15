"""Turning saved runs and scores into the results tables.

The department asks for performance data tables per parameter with a
comparative analysis against existing systems. This module produces them,
and it produces them from the score documents on disk rather than from
anything retyped by hand, so every figure in the dissertation can be traced
to a file, and through that file to a run, and through that run to the
invocation and the raw tool output that produced it.

Four tables, because one would flatten the result into something untrue:

1. Detection accuracy. The headline confusion matrix and its rates.
2. Per-class detection. A tool good at one class and blind to the other
   reports the same aggregate F1 as a tool mediocre at both.
3. Efficiency and disclosure. Requests, wall-clock, and -- importantly --
   the findings each tool raised that are NOT authorization claims. That
   column is where the general-purpose scanners legitimately win, and
   omitting it would make the comparison look rigged.
4. Capability. A qualitative matrix, and the only place Burp Suite
   Community appears, because Community Edition ships no automated scanner
   and a zero from it would measure the licence tier rather than the tool.

Where a figure varies across repeats it is written as mean +/- standard
deviation. Where it does not vary it is written plainly, because "1.000 +/-
0.000" invites a reader to wonder what moved when nothing did.
"""

from __future__ import annotations

import csv
import json
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

#: Column order for the accuracy table.
_ACCURACY_FIELDS = (
    ("true_positives", "TP", 0),
    ("false_positives", "FP", 0),
    ("true_negatives", "TN", 0),
    ("false_negatives", "FN", 0),
    ("precision", "Precision", 3),
    ("recall", "Recall", 3),
    ("f1", "F1", 3),
    ("accuracy", "Accuracy", 3),
    ("false_positive_rate", "FPR", 3),
)

#: Qualitative capability matrix. Every cell here is a claim about what a
#: tool can do, established either from its own documentation or from the
#: runs in this study, and each is stated so a reader can check it.
#:
#: Burp Suite Community appears only here. Its automated scanner is a
#: Professional-edition feature, so it cannot participate in an automated
#: accuracy benchmark at all; scoring it zero would measure the licence.
_CAPABILITIES: tuple[tuple[str, ...], ...] = (
    (
        "Capability",
        "This scanner",
        "OWASP ZAP",
        "OFFAT",
        "OFFAT (assisted)",
        "Burp Community",
    ),
    ("Automated scanning", "yes", "yes", "yes", "yes", "no (Pro only)"),
    ("Consumes OpenAPI spec", "yes", "yes", "yes", "yes", "manual import"),
    ("Authenticated scanning", "yes", "yes", "yes", "yes", "manual"),
    ("Holds several identities at once", "yes", "no", "no", "two actors", "manual"),
    ("Discovers which objects exist", "yes", "no", "no", "no", "manual"),
    ("Learns object ownership", "yes", "no", "no", "no", "manual"),
    ("Attempts BOLA", "yes", "no", "yes (fuzzed ids)", "yes (fuzzed ids)", "manual"),
    ("Attempts BFLA", "yes", "no", "partial", "yes", "manual"),
    ("Needs policy supplied first", "no", "n/a", "n/a", "yes", "n/a"),
    ("Declares what it did not probe", "yes", "no", "no", "no", "n/a"),
    ("Evidence per finding", "yes", "yes", "yes", "yes", "manual"),
    ("Safety policy on destructive calls", "yes", "no", "no", "no", "n/a"),
    ("Licence", "project", "Apache-2.0", "MIT", "MIT", "proprietary, free tier"),
)


def _load(directory: Path, pattern: str) -> list[dict[str, Any]]:
    documents = []
    for path in sorted(directory.glob(pattern)):
        try:
            documents.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    return documents


def _group(documents: Iterable[dict], key: str = "tool") -> dict[str, list[dict]]:
    """Group documents by tool name.

    Score documents name their tool with a plain string; run documents nest
    it inside an object alongside the version and image. Both shapes are
    grouped here rather than in two near-identical callers, because the one
    place they differ is exactly where a mistake would be silent.
    """
    grouped: dict[str, list[dict]] = defaultdict(list)
    for document in documents:
        value = document.get(key)
        if isinstance(value, dict):
            value = value.get("name")
        grouped[str(value or "?")].append(document)
    return dict(grouped)


def _cell(values: list[float | int | None], places: int) -> str:
    """One table cell: a plain figure, a spread, or an honest dash.

    None is rendered as a dash rather than zero throughout. An undefined
    precision -- no findings raised, so nothing to be right or wrong about --
    is a different statement from a precision of zero, and collapsing the two
    would misreport every tool that stayed silent.
    """
    present = [value for value in values if value is not None]
    if not present:
        return "--"
    if len(set(present)) == 1:
        single = present[0]
        return f"{single:.{places}f}" if places else f"{single:g}"
    mean = statistics.mean(present)
    spread = statistics.stdev(present) if len(present) > 1 else 0.0
    return f"{mean:.{places}f} +/- {spread:.{places}f}"


def accuracy_table(scores: dict[str, list[dict]], section: str) -> list[list[str]]:
    header = ["Tool", "Runs"] + [label for _, label, _ in _ACCURACY_FIELDS]
    rows = [header]
    for tool in sorted(scores):
        documents = scores[tool]
        row = [tool, str(len(documents))]
        for field, _, places in _ACCURACY_FIELDS:
            row.append(_cell([d[section].get(field) for d in documents], places))
        rows.append(row)
    return rows


def per_class_table(scores: dict[str, list[dict]]) -> list[list[str]]:
    header = [
        "Tool",
        "BOLA Precision",
        "BOLA Recall",
        "BOLA F1",
        "BFLA Precision",
        "BFLA Recall",
        "BFLA F1",
    ]
    rows = [header]
    for tool in sorted(scores):
        documents = scores[tool]
        row = [tool]
        for vulnerability_class in ("BOLA", "BFLA"):
            for field in ("precision", "recall", "f1"):
                row.append(
                    _cell(
                        [
                            d["by_class"]["as_run"]
                            .get(vulnerability_class, {})
                            .get(field)
                            for d in documents
                        ],
                        3,
                    )
                )
        rows.append(row)
    return rows


def efficiency_table(
    scores: dict[str, list[dict]], runs: dict[str, list[dict]]
) -> list[list[str]]:
    header = [
        "Tool",
        "Requests",
        "Duration (s)",
        "Requests per TP",
        "Authorization findings",
        "Other-class findings",
        "Off-spec findings",
        "Findings with evidence",
        "Coverage",
    ]
    rows = [header]
    for tool in sorted(scores):
        documents = scores[tool]
        tool_runs = runs.get(tool, [])
        considered = [d["findings_considered"] for d in documents]

        evidence = "--"
        if tool_runs:
            totals = [len(r.get("findings", [])) for r in tool_runs]
            withev = [
                sum(1 for f in r.get("findings", []) if f.get("has_evidence"))
                for r in tool_runs
            ]
            if sum(totals):
                evidence = f"{100 * sum(withev) / sum(totals):.0f}%"

        rows.append(
            [
                tool,
                _cell([d["efficiency"].get("requests_issued") for d in documents], 0),
                _cell([d["efficiency"].get("duration_seconds") for d in documents], 1),
                _cell(
                    [d["efficiency"].get("requests_per_true_positive") for d in documents],
                    1,
                ),
                _cell([c.get("graded_authorization") for c in considered], 0),
                _cell([c.get("other_class") for c in considered], 0),
                _cell([c.get("unmapped_endpoint") for c in considered], 0),
                evidence,
                documents[0].get("coverage_source", "--"),
            ]
        )
    return rows


def capability_table() -> list[list[str]]:
    return [list(row) for row in _CAPABILITIES]


def to_markdown(rows: list[list[str]]) -> str:
    header, *body = rows
    lines = ["| " + " | ".join(header) + " |"]
    lines.append("|" + "|".join("---" for _ in header) + "|")
    for row in body:
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def to_latex(rows: list[list[str]], caption: str, label: str) -> str:
    header, *body = rows

    def escape(text: str) -> str:
        for old, new in (("_", r"\_"), ("%", r"\%"), ("&", r"\&"), ("+/-", r"$\pm$")):
            text = text.replace(old, new)
        return text

    lines = [
        r"\begin{table}[htbp]",
        r"\centering",
        f"\\caption{{{escape(caption)}}}",
        f"\\label{{{label}}}",
        "\\begin{tabular}{l" + "r" * (len(header) - 1) + "}",
        r"\toprule",
        " & ".join(escape(c) for c in header) + r" \\",
        r"\midrule",
    ]
    lines += [" & ".join(escape(c) for c in row) + r" \\" for row in body]
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}"]
    return "\n".join(lines)


def write_table(
    rows: list[list[str]], directory: Path, stem: str, caption: str
) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    written = []

    csv_path = directory / f"{stem}.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        csv.writer(handle).writerows(rows)
    written.append(csv_path)

    md_path = directory / f"{stem}.md"
    md_path.write_text(f"**{caption}**\n\n" + to_markdown(rows) + "\n", encoding="utf-8")
    written.append(md_path)

    tex_path = directory / f"{stem}.tex"
    tex_path.write_text(
        to_latex(rows, caption, f"tab:{stem.replace('_', '-')}") + "\n",
        encoding="utf-8",
    )
    written.append(tex_path)
    return written


def build_tables(output_dir: str | Path, target: str) -> int:
    root = Path(output_dir)
    scores = _group(_load(root / "scores", f"score-{target}-*.json"))
    runs = _group(_load(root / "runs", f"run-{target}-*.json"))

    if not scores:
        print(f"ERROR: no score documents for target {target!r} in {root / 'scores'}")
        print("       run 'python -m bench run' first")
        return 2

    directory = root / "tables"
    specifications = [
        (
            accuracy_table(scores, "as_run"),
            "accuracy_as_run",
            "Detection accuracy as run, against the ground-truth manifest "
            f"({target})",
        ),
        (
            accuracy_table(scores, "detection_only"),
            "accuracy_detection_only",
            "Detection accuracy restricted to endpoints each tool actually "
            f"probed ({target})",
        ),
        (
            per_class_table(scores),
            "per_class",
            f"Detection by vulnerability class ({target})",
        ),
        (
            efficiency_table(scores, runs),
            "efficiency",
            f"Efficiency, disclosure and coverage ({target})",
        ),
        (
            capability_table(),
            "capability",
            "Capability comparison. Burp Suite Community appears here only: "
            "its automated scanner is a Professional-edition feature, so it "
            "cannot take part in an automated accuracy benchmark",
        ),
    ]

    print(f"Results tables -- target {target}\n")
    for index, (rows, stem, caption) in enumerate(specifications, start=1):
        write_table(rows, directory, stem, caption)
        print(f"Table {index}. {caption}\n")
        print(to_markdown(rows))
        print()

    runs_per_tool = {tool: len(documents) for tool, documents in sorted(scores.items())}
    print(f"Repeats per tool: {runs_per_tool}")
    print(f"Written to {directory.resolve()} as .csv, .md and .tex")
    return 0
