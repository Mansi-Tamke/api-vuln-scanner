"""One adapter per tool: run it, then translate what it says.

Every entrant is invoked the same way -- as an external process, timed from
the outside -- and every entrant's output is converted into the same ToolRun
by the same resolver. That includes this project's own scanner, which is run
through a subprocess like everyone else rather than imported and called
directly. Importing it would be faster, and would quietly hand it a duration
figure no containerised competitor could match for reasons having nothing to
do with detection.
"""

from __future__ import annotations

from dataclasses import dataclass
from importlib import import_module
from typing import Any, Callable

from bench.config import BenchConfig, Target, Tool
from bench.normalize import EndpointResolver, ToolRun


class AdapterError(Exception):
    """Raised when a tool could not be run, or its output not understood."""


@dataclass(frozen=True)
class AdapterContext:
    """Everything an adapter needs to perform one repeat of one tool."""

    config: BenchConfig
    target: Target
    tool: Tool
    resolver: EndpointResolver
    repeat: int


@dataclass(frozen=True)
class AdapterResult:
    """A normalised run, plus the tool's coverage block if it reported one.

    Only a tool that declares which endpoints it declined to probe can supply
    coverage. Competitors do not, so theirs is None and the scorer records
    their true negatives as assumed rather than earned.
    """

    run: ToolRun
    coverage: dict[str, Any] | None = None


#: Adapters are imported lazily, by name. An unwritten adapter, or one whose
#: dependencies are missing, must not prevent an unrelated tool from running.
_REGISTRY: dict[str, str] = {
    "scanner": "bench.adapters.own_scanner",
    "zap": "bench.adapters.zap",
    # Both OFFAT profiles share one adapter; it branches on the tool name.
    "offat": "bench.adapters.offat",
    "offat-assisted": "bench.adapters.offat",
}


def get_adapter(name: str) -> Callable[[AdapterContext], AdapterResult]:
    """The adapter function for a tool, or a message naming what exists."""
    module_name = _REGISTRY.get(name)
    if module_name is None:
        known = ", ".join(sorted(_REGISTRY)) or "(none)"
        raise AdapterError(
            f"no adapter written yet for tool {name!r}; available: {known}"
        )
    return import_module(module_name).run