"""Loading and validating bench.toml.

scanner.toml says how to scan one target. bench.toml says which tools are
being compared, against which targets, and under what run conditions. They
are deliberately separate files: the scanner's own configuration is part of
what is being measured, so it must not double as the measuring instrument's
settings.

Every target carries two base URLs. A tool running as a Python process on
this machine reaches the testbed at 127.0.0.1; a tool running inside a
container reaches the very same testbed at host.docker.internal, because
inside a container 127.0.0.1 is the container itself. Recording both here
means no adapter ever has to guess, and a containerised tool pointed at the
wrong one cannot quietly report a clean bill of health.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: Default configuration filename, resolved relative to the repository root.
BENCH_CONFIG_NAME = "bench.toml"

#: How a tool is invoked. Adapters in later steps dispatch on this.
TOOL_KINDS = ("native", "container", "python", "manual")


class BenchConfigError(Exception):
    """Raised when bench.toml is missing, malformed or incomplete."""


@dataclass(frozen=True)
class Target:
    """One system under test, and the two ways of reaching it."""

    name: str
    description: str
    base_url: str
    container_base_url: str
    openapi_path: str
    health_path: str
    ground_truth: str
    enabled: bool

    @property
    def openapi_url(self) -> str:
        return self.base_url.rstrip("/") + self.openapi_path

    @property
    def health_url(self) -> str:
        return self.base_url.rstrip("/") + self.health_path


@dataclass(frozen=True)
class Tool:
    """One entrant in the comparison.

    'scored' and 'enabled' are different questions. A tool is scored if its
    output can be graded against the ground truth at all; Burp Community is
    an entrant but not a scored one, because Community Edition ships no
    automated scanner and a zero from it would measure the licence, not the
    tool. A tool is enabled if its adapter has been written yet.
    """

    name: str
    description: str
    kind: str
    image: str
    scored: bool
    enabled: bool


@dataclass(frozen=True)
class RunSettings:
    """Conditions applied to every run in the comparison."""

    output_dir: str
    repeats: int
    request_timeout: float
    #: Shell command restoring the target to its declared state between
    #: repeats. Empty means the harness will verify the fixture and stop on
    #: damage rather than repair it -- which is the safe default, because
    #: silently re-running a destructive command is worse than halting.
    reset_command: str = ""
    reset_wait_seconds: float = 30.0


@dataclass(frozen=True)
class BenchConfig:
    """The whole benchmark definition, as loaded from disk."""

    source: Path
    run: RunSettings
    targets: tuple[Target, ...]
    tools: tuple[Tool, ...]

    def enabled_targets(self) -> tuple[Target, ...]:
        return tuple(item for item in self.targets if item.enabled)

    def enabled_tools(self) -> tuple[Tool, ...]:
        return tuple(item for item in self.tools if item.enabled)

    def target(self, name: str) -> Target:
        for item in self.targets:
            if item.name == name:
                return item
        known = ", ".join(item.name for item in self.targets)
        raise BenchConfigError(f"no target named {name!r}; known targets: {known}")

    def tool(self, name: str) -> Tool:
        for item in self.tools:
            if item.name == name:
                return item
        known = ", ".join(item.name for item in self.tools)
        raise BenchConfigError(f"no tool named {name!r}; known tools: {known}")


def _require(table: dict[str, Any], key: str, kind: type, *, where: str) -> Any:
    """Fetch a required key, failing with a message that names the section."""
    if key not in table:
        raise BenchConfigError(f"{where}: missing required key {key!r}")
    value = table[key]
    # bool is a subclass of int in Python, so an int field would silently
    # accept `true`. Reject that rather than carry a nonsense value forward.
    if kind is int and isinstance(value, bool):
        raise BenchConfigError(f"{where}: {key!r} must be an integer, got a boolean")
    if not isinstance(value, kind):
        raise BenchConfigError(
            f"{where}: {key!r} must be {kind.__name__}, "
            f"got {type(value).__name__}"
        )
    return value


def _reject_duplicates(names: list[str], what: str) -> None:
    seen: set[str] = set()
    for name in names:
        if name in seen:
            raise BenchConfigError(f"duplicate {what} name: {name!r}")
        seen.add(name)


def _target_from(table: dict[str, Any], index: int) -> Target:
    where = f"[[targets]] #{index}"
    name = _require(table, "name", str, where=where)
    where = f"[[targets]] {name!r}"
    return Target(
        name=name,
        description=table.get("description", ""),
        base_url=_require(table, "base_url", str, where=where).rstrip("/"),
        container_base_url=_require(
            table, "container_base_url", str, where=where
        ).rstrip("/"),
        openapi_path=_require(table, "openapi_path", str, where=where),
        health_path=_require(table, "health_path", str, where=where),
        ground_truth=_require(table, "ground_truth", str, where=where),
        enabled=bool(table.get("enabled", True)),
    )


def _tool_from(table: dict[str, Any], index: int) -> Tool:
    where = f"[[tools]] #{index}"
    name = _require(table, "name", str, where=where)
    where = f"[[tools]] {name!r}"
    kind = _require(table, "kind", str, where=where)
    if kind not in TOOL_KINDS:
        raise BenchConfigError(
            f"{where}: unknown kind {kind!r}; expected one of {', '.join(TOOL_KINDS)}"
        )
    image = table.get("image", "")
    if kind == "container" and not image:
        raise BenchConfigError(f"{where}: kind 'container' requires an 'image'")
    return Tool(
        name=name,
        description=table.get("description", ""),
        kind=kind,
        image=image,
        scored=bool(table.get("scored", True)),
        enabled=bool(table.get("enabled", True)),
    )


def load_config(path: str | Path | None = None) -> BenchConfig:
    """Read and validate bench.toml, or fail with a message naming the fault."""
    source = Path(path) if path else Path.cwd() / BENCH_CONFIG_NAME
    if not source.is_file():
        raise BenchConfigError(
            f"configuration not found: {source}\n"
            f"       run this command from the repository root "
            f"(D:\\api-vuln-scanner)"
        )

    try:
        raw = tomllib.loads(source.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise BenchConfigError(f"{source}: not valid TOML ({exc})") from exc

    run_table = _require(raw, "run", dict, where=str(source))
    run = RunSettings(
        output_dir=_require(run_table, "output_dir", str, where="[run]"),
        repeats=_require(run_table, "repeats", int, where="[run]"),
        request_timeout=float(run_table.get("request_timeout", 10.0)),
        reset_command=str(run_table.get("reset_command", "")),
        reset_wait_seconds=float(run_table.get("reset_wait_seconds", 30.0)),
    )
    if run.repeats < 1:
        raise BenchConfigError("[run]: 'repeats' must be at least 1")

    targets = tuple(
        _target_from(item, index)
        for index, item in enumerate(raw.get("targets", []), start=1)
    )
    if not targets:
        raise BenchConfigError(f"{source}: at least one [[targets]] entry is required")

    tools = tuple(
        _tool_from(item, index)
        for index, item in enumerate(raw.get("tools", []), start=1)
    )
    if not tools:
        raise BenchConfigError(f"{source}: at least one [[tools]] entry is required")

    _reject_duplicates([item.name for item in targets], "target")
    _reject_duplicates([item.name for item in tools], "tool")

    return BenchConfig(
        source=source.resolve(), run=run, targets=targets, tools=tools
    )