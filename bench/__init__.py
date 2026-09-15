"""Module 4 - comparative benchmark harness.

Modules 1-3 built one scanner and measured it. Module 4 measures several,
the same way, on the same targets, against the same answer key.

Everything in this package exists to support one claim: that no tool in the
comparison -- including this project's own scanner -- was scored by a
friendlier rule than any other. A benchmark written by the author of one of
the entrants is only as credible as its evidence that it was fair, so every
run records the tool version and the exact configuration it ran under, and
every tool's output is scored by the same code path.
"""

__all__ = ["__version__"]

__version__ = "0.1.0"