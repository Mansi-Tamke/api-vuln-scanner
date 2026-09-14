"""One definition of what changed between two scans.

Two things need this answer and must never disagree about it: the
``/api/metrics/diff`` endpoint a person reads, and the alert engine that
decides whether to wake someone at 3am. If each carried its own copy of the
rule the copies would drift, and the drift would be invisible -- the
dashboard saying a defect was fixed while the alerting treated it as merely
unprobed, or the reverse. So the rule lives here once, and both call it.

**Four outcomes, not three.** A finding present in the earlier scan and
absent from the later one has two possible explanations, and they are
opposites:

* the later scan probed that endpoint and found nothing -- ``FIXED``;
* the later scan never probed that endpoint at all -- ``NOT_TESTED``.

Collapsing them lets a safety setting look like a security improvement.
``allow_state_changing = false`` declines to send destructive probes, which
is the correct default; if that silence were read as "fixed", turning on a
safety control would appear to repair the target. Module 2 records why it
skipped each operation in the report's coverage block, so the distinction is
read from the engine's own statement rather than guessed at here.

This module deals in ORM rows and plain dataclasses. It knows nothing about
HTTP, so the endpoint can shape the result into a response and the alert
engine can act on it, without either constraining the other.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from server.models import Finding, Scan


class Outcome(StrEnum):
    """What became of one finding between two scans."""

    NEW = "new"
    PERSISTING = "persisting"
    FIXED = "fixed"
    NOT_TESTED = "not_tested"


@dataclass(frozen=True)
class FindingChange:
    """One finding and what happened to it."""

    outcome: Outcome
    finding: Finding

    #: Set on PERSISTING when the severity moved between the two scans.
    severity_changed_from: str | None = None

    #: Set on NOT_TESTED: the scanner's own stated reason for skipping.
    reason: str | None = None


@dataclass(frozen=True)
class ScanComparison:
    """Every finding from either scan, classified."""

    base_scan: Scan
    head_scan: Scan
    changes: tuple[FindingChange, ...]

    def of(self, outcome: Outcome) -> tuple[FindingChange, ...]:
        """Every change with the given outcome, in classification order."""
        return tuple(item for item in self.changes if item.outcome is outcome)

    @property
    def new(self) -> tuple[FindingChange, ...]:
        return self.of(Outcome.NEW)

    @property
    def persisting(self) -> tuple[FindingChange, ...]:
        return self.of(Outcome.PERSISTING)

    @property
    def fixed(self) -> tuple[FindingChange, ...]:
        return self.of(Outcome.FIXED)

    @property
    def not_tested(self) -> tuple[FindingChange, ...]:
        return self.of(Outcome.NOT_TESTED)


def untested_endpoints(scan: Scan) -> dict[str, str]:
    """Endpoints the scan explicitly declined to probe, mapped to the reason.

    Read from Module 2's coverage block rather than inferred. The engine is
    the only component that knows why it skipped an operation, and it records
    that reason precisely so a later reader does not have to guess.
    """
    coverage = scan.coverage or {}
    skipped: dict[str, str] = {}
    for section in ("bfla", "bola"):
        block = coverage.get(section) or {}
        for entry in block.get("untested") or []:
            key = entry.get("endpoint_key")
            if key:
                skipped[key] = entry.get("reason", "not tested")
    return skipped


def compare(base_scan: Scan, head_scan: Scan) -> ScanComparison:
    """Classify every finding in either scan.

    Findings are matched by ``finding_ref`` -- the scanner's own identifier,
    which Module 2 derives from the vulnerability class and the endpoint
    rather than from a row number. The same defect therefore carries the same
    reference on every run, which is what makes "the same finding" a
    meaningful phrase across two scans at all.

    Args:
        base_scan: The earlier scan, with its findings loaded.
        head_scan: The later scan, with its findings loaded.

    Returns:
        A ScanComparison holding one FindingChange per distinct finding.
    """
    base_findings = {item.finding_ref: item for item in base_scan.findings}
    head_findings = {item.finding_ref: item for item in head_scan.findings}
    skipped_by_head = untested_endpoints(head_scan)

    changes: list[FindingChange] = []

    for reference, finding in head_findings.items():
        previous = base_findings.get(reference)
        if previous is None:
            changes.append(FindingChange(Outcome.NEW, finding))
            continue

        changed = (
            previous.severity.value
            if previous.severity != finding.severity
            else None
        )
        changes.append(
            FindingChange(
                Outcome.PERSISTING, finding, severity_changed_from=changed
            )
        )

    for reference, finding in base_findings.items():
        if reference in head_findings:
            continue

        # The endpoint was skipped by the later scan: its absence says
        # nothing about whether the defect is still there.
        reason = skipped_by_head.get(finding.endpoint_key)
        if reason is not None:
            changes.append(
                FindingChange(Outcome.NOT_TESTED, finding, reason=reason)
            )
        else:
            changes.append(FindingChange(Outcome.FIXED, finding))

    return ScanComparison(
        base_scan=base_scan,
        head_scan=head_scan,
        changes=tuple(changes),
    )
