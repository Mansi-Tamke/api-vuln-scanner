"""Figures for the results chapter, built from the saved score documents.

Three figures, each answering one question a table answers less well:

1. Detection by vulnerability class. The central claim of the study, and the
   one place the tools separate completely rather than by degree.
2. What each tool reported. Not every finding is an authorization claim, and
   a figure that showed only the graded column would hide the fact that the
   general-purpose scanner found far more than this one -- just not of the
   kind being measured.
3. Cost. Requests issued and wall-clock time, drawn as two panels rather
   than one chart with two vertical scales: a dual axis lets the author
   choose where the lines cross, which is why it is never used here.

Colour follows a validated categorical order (blue, orange, aqua) and every
series also carries a hatch, so the figures survive greyscale printing and
colour-vision deficiency without relying on hue alone. Values are printed on
the marks, because a dissertation figure is read once and not hovered.
"""

from __future__ import annotations

import json
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator

#: Validated categorical slots, in fixed order. Never cycled, never reordered
#: per chart: a colour identifies a series, not a rank.
_SERIES = ("#2a78d6", "#eb6834", "#1baf7a")
_HATCH = ("", "///", "...")

_SURFACE = "#fcfcfb"
_INK = "#0b0b0b"
_INK_MUTED = "#52514e"
_GRID = "#e3e2de"

#: Presentation order, so the tool under study is not silently first.
_ORDER = ("zap", "offat", "offat-assisted", "scanner")
_LABELS = {
    "zap": "OWASP ZAP",
    "offat": "OFFAT",
    "offat-assisted": "OFFAT\n(assisted)",
    "scanner": "This scanner",
}


def _load_scores(output_dir: Path, target: str) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict]] = defaultdict(list)
    for path in sorted((output_dir / "scores").glob(f"score-{target}-*.json")):
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        grouped[str(document.get("tool", "?"))].append(document)
    return dict(grouped)


def _tools(scores: dict[str, list[dict]]) -> list[str]:
    """Known tools in presentation order, then anything unexpected."""
    known = [name for name in _ORDER if name in scores]
    return known + [name for name in sorted(scores) if name not in _ORDER]


def _mean(values: list[Any]) -> float | None:
    present = [v for v in values if v is not None]
    return statistics.mean(present) if present else None


def _style(axes, ylabel: str, ymax: float | None = None) -> None:
    axes.set_facecolor(_SURFACE)
    axes.set_ylabel(ylabel, color=_INK_MUTED, fontsize=9)
    axes.tick_params(colors=_INK_MUTED, labelsize=9, length=0)
    axes.grid(axis="y", color=_GRID, linewidth=0.8)
    axes.set_axisbelow(True)
    for side in ("top", "right", "left"):
        axes.spines[side].set_visible(False)
    axes.spines["bottom"].set_color(_GRID)
    if ymax is not None:
        axes.set_ylim(0, ymax)


def figure_per_class(scores: dict[str, list[dict]], path: Path) -> Path:
    """Recall by vulnerability class -- the study's central result."""
    tools = _tools(scores)
    classes = ("BOLA", "BFLA")
    values = {
        name: [
            _mean(
                [
                    d["by_class"]["as_run"].get(name, {}).get("recall")
                    for d in scores[tool]
                ]
            )
            or 0.0
            for tool in tools
        ]
        for name in classes
    }

    figure, axes = plt.subplots(figsize=(7.2, 3.6), dpi=200)
    figure.patch.set_facecolor(_SURFACE)
    width = 0.34
    positions = range(len(tools))

    for index, name in enumerate(classes):
        offsets = [p + (index - 0.5) * (width + 0.02) for p in positions]
        bars = axes.bar(
            offsets,
            values[name],
            width=width,
            color=_SERIES[index],
            hatch=_HATCH[index],
            edgecolor=_SURFACE,
            linewidth=1.2,
            label=f"{name} recall",
        )
        for bar, value in zip(bars, values[name]):
            axes.text(
                bar.get_x() + bar.get_width() / 2,
                value + 0.03,
                f"{value:.3f}",
                ha="center",
                va="bottom",
                fontsize=8.5,
                color=_INK,
            )

    axes.set_xticks(list(positions))
    axes.set_xticklabels([_LABELS.get(t, t) for t in tools], color=_INK, fontsize=9)
    _style(axes, "Recall", ymax=1.18)
    axes.set_title(
        "Detection by vulnerability class, mean of five runs",
        color=_INK,
        fontsize=11,
        loc="left",
        pad=12,
    )
    legend = axes.legend(frameon=False, fontsize=9, loc="upper left", ncols=2)
    for text in legend.get_texts():
        text.set_color(_INK_MUTED)
    figure.tight_layout()
    figure.savefig(path, facecolor=_SURFACE)
    plt.close(figure)
    return path


def figure_composition(scores: dict[str, list[dict]], path: Path) -> Path:
    """What each tool reported, graded and otherwise."""
    tools = _tools(scores)
    keys = (
        ("graded_authorization", "Authorization findings (graded)"),
        ("other_class", "Findings of other classes"),
        ("unmapped_endpoint", "Findings outside the specification"),
    )
    series = {
        key: [
            _mean([d["findings_considered"].get(key) for d in scores[tool]]) or 0.0
            for tool in tools
        ]
        for key, _ in keys
    }

    figure, axes = plt.subplots(figsize=(7.2, 3.6), dpi=200)
    figure.patch.set_facecolor(_SURFACE)
    positions = list(range(len(tools)))
    bottoms = [0.0] * len(tools)

    for index, (key, label) in enumerate(keys):
        axes.bar(
            positions,
            series[key],
            width=0.5,
            bottom=bottoms,
            color=_SERIES[index],
            hatch=_HATCH[index],
            edgecolor=_SURFACE,
            linewidth=1.2,
            label=label,
        )
        for position, value, bottom in zip(positions, series[key], bottoms):
            if value >= 2:
                axes.text(
                    position,
                    bottom + value / 2,
                    f"{value:.0f}",
                    ha="center",
                    va="center",
                    fontsize=8.5,
                    color="#ffffff" if index != 2 else _INK,
                )
        bottoms = [b + v for b, v in zip(bottoms, series[key])]

    for position, total in zip(positions, bottoms):
        axes.text(
            position, total + 1.2, f"{total:.0f}", ha="center", fontsize=8.5, color=_INK
        )

    axes.set_xticks(positions)
    axes.set_xticklabels([_LABELS.get(t, t) for t in tools], color=_INK, fontsize=9)
    _style(axes, "Findings reported", ymax=max(bottoms) * 1.25 + 1)
    axes.yaxis.set_major_locator(MaxNLocator(integer=True))
    axes.set_title(
        "What each tool reported, mean of five runs",
        color=_INK,
        fontsize=11,
        loc="left",
        pad=12,
    )
    legend = axes.legend(frameon=False, fontsize=8.5, loc="upper right")
    for text in legend.get_texts():
        text.set_color(_INK_MUTED)
    figure.tight_layout()
    figure.savefig(path, facecolor=_SURFACE)
    plt.close(figure)
    return path


def figure_cost(scores: dict[str, list[dict]], path: Path) -> Path:
    """Requests and wall-clock, as two panels.

    Deliberately not one chart with two vertical scales. A dual axis lets
    whoever draws it decide where the two series appear to cross, which
    makes it the one chart form this study will not use.
    """
    tools = _tools(scores)
    requests = [
        _mean([d["efficiency"].get("requests_issued") for d in scores[t]]) for t in tools
    ]
    durations = [
        _mean([d["efficiency"].get("duration_seconds") for d in scores[t]]) or 0.0
        for t in tools
    ]
    spread = [
        (
            statistics.stdev(
                [
                    d["efficiency"]["duration_seconds"]
                    for d in scores[t]
                    if d["efficiency"].get("duration_seconds") is not None
                ]
            )
            if len(scores[t]) > 1
            else 0.0
        )
        for t in tools
    ]

    figure, (left, right) = plt.subplots(1, 2, figsize=(7.6, 3.4), dpi=200)
    figure.patch.set_facecolor(_SURFACE)
    positions = list(range(len(tools)))
    labels = [_LABELS.get(t, t) for t in tools]

    drawn = [value if value is not None else 0.0 for value in requests]
    left.bar(positions, drawn, width=0.5, color=_SERIES[0], edgecolor=_SURFACE, linewidth=1.2)
    for position, value in zip(positions, requests):
        if value is None:
            # ZAP reports URLs rather than request counts. Printing a zero
            # would claim it made no requests, which is false.
            left.text(
                position, 4, "not\nreported", ha="center", fontsize=8, color=_INK_MUTED
            )
        else:
            left.text(
                position, value + 4, f"{value:.0f}", ha="center", fontsize=8.5, color=_INK
            )
    left.set_xticks(positions)
    left.set_xticklabels(labels, color=_INK, fontsize=8.5)
    _style(left, "HTTP requests issued", ymax=max(drawn) * 1.25 + 10)
    left.set_title("Requests", color=_INK, fontsize=10, loc="left", pad=10)

    right.bar(
        positions,
        durations,
        width=0.5,
        color=_SERIES[1],
        hatch=_HATCH[1],
        edgecolor=_SURFACE,
        linewidth=1.2,
        yerr=spread,
        capsize=3,
        ecolor=_INK_MUTED,
    )
    for position, value, error in zip(positions, durations, spread):
        right.text(
            position,
            value + error + 3,
            f"{value:.1f}",
            ha="center",
            fontsize=8.5,
            color=_INK,
        )
    right.set_xticks(positions)
    right.set_xticklabels(labels, color=_INK, fontsize=8.5)
    _style(right, "Seconds per scan", ymax=(max(durations) + max(spread)) * 1.3)
    right.set_title(
        "Duration (mean, sd bars)", color=_INK, fontsize=10, loc="left", pad=10
    )

    figure.tight_layout()
    figure.savefig(path, facecolor=_SURFACE)
    plt.close(figure)
    return path


def build_charts(output_dir: str | Path, target: str) -> int:
    root = Path(output_dir)
    scores = _load_scores(root, target)
    if not scores:
        print(f"ERROR: no score documents for target {target!r} in {root / 'scores'}")
        print("       run 'python -m bench run' first")
        return 2

    directory = root / "figures"
    directory.mkdir(parents=True, exist_ok=True)

    written = [
        figure_per_class(scores, directory / "fig1_detection_by_class.png"),
        figure_composition(scores, directory / "fig2_findings_composition.png"),
        figure_cost(scores, directory / "fig3_cost.png"),
    ]

    print(f"Figures -- target {target}\n")
    for path in written:
        print(f"  {path.resolve()}")
    print(f"\n{len(written)} figures written to {directory.resolve()}")
    return 0
