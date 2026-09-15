"""The one table deciding whether a finding claims an authorization flaw.

This project's scanner declares its class in a machine-readable field. No
competitor does -- ZAP, OFFAT and Schemathesis emit prose alert names -- so
something must decide whether "Access Control Issue - Improper
Authorization" counts as a BFLA claim.

That decision is kept here, in one visible list, rather than scattered
through four adapters, because a rule nobody can state is a rule nobody can
audit. And it is deliberately written GENEROUSLY toward the competition: any
name suggesting an authorization problem is credited as an authorization
claim, so a borderline competitor finding becomes a true positive rather
than being quietly discarded. When the author of a benchmark is also an
entrant in it, erring in the competitors' favour is the only safe direction
to err.

The resulting asymmetry is real and should be stated in the methodology
rather than hidden: this project's tool declares its own class, while
competitors' classes are inferred from their own wording by the table below.
"""

from __future__ import annotations

#: Substring -> authorization class. Order matters: the more specific object
#: level patterns are tested before the generic access control ones, so that
#: "broken object level authorization" is not swallowed by "access control".
#:
#: Matching is case-insensitive substring matching, not exact naming. Tools
#: rename their rules between releases, and a benchmark that silently stops
#: recognising a competitor's finding after an upgrade is worse than one that
#: occasionally over-credits.
AUTHORIZATION_PATTERNS: tuple[tuple[str, str], ...] = (
    # Object-level: the caller reached an object belonging to someone else.
    ("broken object level authorization", "BOLA"),
    ("object level authorization", "BOLA"),
    ("insecure direct object reference", "BOLA"),
    ("direct object reference", "BOLA"),
    ("idor", "BOLA"),
    ("bola", "BOLA"),
    # Function-level: the caller invoked a function above their role.
    ("broken function level authorization", "BFLA"),
    ("function level authorization", "BFLA"),
    ("missing function level access control", "BFLA"),
    ("bfla", "BFLA"),
    ("improper authorization", "BFLA"),
    ("privilege escalation", "BFLA"),
    ("access control issue", "BFLA"),
    ("broken access control", "BFLA"),
    ("unauthorized access", "BFLA"),
    ("forced browsing", "BFLA"),
    # OFFAT names one rule inconsistently: its console label reads "Checking
    # for Missing Authorization" while the record it writes into results
    # says "Missing Authentication Test with Fuzzed Params". Authentication
    # and authorization are not the same thing, and what the rule actually
    # keys on is the absence of a `security` declaration in the
    # specification rather than an observed violation -- it fires on
    # correctly-protected endpoints too.
    #
    # It is credited anyway. This table's stated policy is to resolve
    # ambiguous competitor wording in the competitor's favour, and
    # abandoning that policy at the exact moment it costs a point would be
    # the opposite of a fair benchmark. The shallowness of the resulting
    # true positive belongs in the analysis, where it can be shown with
    # evidence, not in a silent refusal to credit it here.
    ("missing authorization", "BFLA"),
    ("missing authentication", "BFLA"),
)


def classify(*texts: str | None) -> str | None:
    """The authorization class a tool's own wording claims, if any.

    Several fields may be passed -- typically an alert name and its
    description. The first pattern matching any of them wins. None means the
    finding claims something other than an authorization flaw, which is a
    real finding about something else, not a false positive.
    """
    haystack = " ".join(text.lower() for text in texts if text)
    if not haystack:
        return None
    for pattern, vulnerability_class in AUTHORIZATION_PATTERNS:
        if pattern in haystack:
            return vulnerability_class
    return None
