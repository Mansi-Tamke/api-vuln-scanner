# Module 4 — Comparative Evaluation, Validation and Conclusions

**Project:** Automated API Vulnerability Scanner & Near-Real-Time BOLA/BFLA Logic-Flaw Detection Engine

This chapter reports the comparative evaluation of the scanner built in Modules 1–3
against existing tools, on the same target, against the same ground truth, scored by
the same code. Every figure quoted here is produced by `python -m bench tables` from
score documents committed under `bench_results/`, and each of those traces back
through a run record to the exact invocation and the raw tool output that produced
it. Nothing in this chapter was transcribed by hand.

---

## 1. Purpose and scope

The question is narrow and deliberately so: **can existing tools detect broken
object-level and function-level authorization, and how does this project's scanner
compare?**

Four automated entrants were measured:

| Entrant | Version | What it is |
|---|---|---|
| `scanner` | 0.1.0 | This project's scanner |
| `zap` | `ghcr.io/zaproxy/zaproxy:stable` | OWASP ZAP, general-purpose DAST |
| `offat` | 0.19.4 | OWASP OFFAT, purpose-built API security tester, default configuration |
| `offat-assisted` | 0.19.4 | OFFAT with a two-actor test-data configuration supplied |

A fifth tool, **Burp Suite Community Edition**, is assessed qualitatively only. Its
automated scanner is a Professional-edition feature; Community Edition provides a
proxy, Repeater and Intruder and performs no unattended scanning. A score of zero
from it would measure the licence tier rather than the tool, so it appears in the
capability comparison and nowhere in the accuracy tables.

The target is the Module 1 testbed: three deliberately vulnerable endpoints, three
secure control twins with identical path shape and response model, and three
endpoints marked out of scope. Authentication is correctly enforced throughout, so
the injected defects are authorization-only and missing authentication is not a
confounding variable.

---

## 2. Method

### 2.1 One scorer, every tool

The central methodological commitment is that **no tool is scored by code written
for it**. `bench/score.py` does not reimplement the scoring rule; it imports
`score_endpoints` and `tally` from `scanner/evaluate.py` — the same functions that
produced the Module 2 figures. There is therefore exactly one definition of a true
positive in this project, and the project's own scanner gains no advantage from
being the tool the scorer was written alongside.

Two implementations of "the same rule" drift. The drift is invisible, because both
look correct, and it drifts toward whichever tool the newer code was written while
looking at. Sharing the function eliminates the possibility rather than managing it.

### 2.2 Normalisation and endpoint resolution

Each tool names the endpoint a finding concerns in its own notation. This project's
scanner uses the OpenAPI template (`GET /vulnerable/documents/{document_id}`); ZAP
reports a concrete URL with scheme, host and query string; OFFAT reports a path. The
ground-truth manifest is keyed by template, so one of those formats already matches
the answer key and the others do not.

Left unreconciled, a competitor that found a genuine flaw would score zero for it and
the chapter would conclude something false. `bench/normalize.py` therefore maps every
tool's endpoint back to its OpenAPI template before scoring, using **specificity
ordering**: patterns with fewer placeholders are matched first, and among equals the
one with more literal text wins, so a literal path is never swallowed by a template
that could also match it. Choosing wrongly would cost two errors from one mistake —
a false positive on one endpoint and a lost true positive on another.

The resolver was verified against all sixteen test cases the manifest declares,
each of which states independently which endpoint it belongs to: **16/16 resolved to
the declared endpoint** (`python -m bench resolve --target testbed`).

Findings whose endpoint cannot be resolved are **kept, counted and reported** in an
`unmapped` bucket rather than discarded. Silently dropping a competitor's output
would be the same offence as mis-matching it, only harder to notice.

### 2.3 What counts as an authorization claim

Only findings that *claim* an authorization flaw are graded. ZAP reporting a missing
`Content-Security-Policy` header on a `/secure/` endpoint is **not** a false
positive: it never claimed an authorization flaw there, and penalising it would
inflate this project's relative precision for no defensible reason. Such findings are
counted separately in an "other classes" column.

This project's scanner declares its class in a machine-readable field. Competitors do
not, so their classes are inferred from their own alert names by a single published
table, `bench/classify.py`. That table is deliberately **generous toward the
competition**: any wording suggesting an authorization problem is credited. The
resulting asymmetry is real and is stated rather than hidden.

One case required a judgement. OFFAT labels a rule "Checking for Missing
Authorization" in its console output but writes `Missing Authentication Test with
Fuzzed Params` into its result records, and what the rule actually keys on is the
absence of a `security` block in the specification combined with a success status —
it fired on `/auth/me`, an endpoint behaving entirely correctly. It was **credited as
a BFLA claim**, because the table's stated policy is to resolve ambiguous competitor
wording in the competitor's favour and abandoning that policy at the moment it costs
a point would be the opposite of a fair benchmark. The shallowness of the resulting
true positive is examined in §4.2 with evidence rather than concealed by refusing
the credit.

### 2.4 Coverage: earned versus assumed

This project's scanner emits a coverage block declaring which endpoints it declined
to probe and why. No competitor does. Competitors are therefore scored with coverage
assumed complete, which **gifts them true negatives** on secure endpoints they may
never have touched. That is generous to them and conservative against this project,
which is the safe direction for a benchmark written by an entrant. Every score
document records `coverage_source` as `reported` or `assumed-complete`, so the
assumption is visible in the data rather than buried in prose.

### 2.5 Fixture integrity

Several entrants issue `DELETE` requests, and the testbed holds its documents in
memory. A tool that scans a target a previous tool has emptied reports nothing found
— output indistinguishable from a genuinely clean system.

`bench/fixture.py` therefore reads the object identifiers the manifest declares
(101–105), fetches each one before **every** measurement, and halts the run naming
what is missing if any has gone. Each run record carries `fixture: intact`. No
measurement in this chapter was taken against a damaged target.

### 2.6 Tool configuration

Configuration is reported in full because a competitor's zero is only meaningful if
the competitor was given a fair chance.

**OWASP ZAP** was run with `zap-api-scan.py`, the OpenAPI specification imported
(`-f openapi`), the alpha rule set enabled (`-a`, its widest policy), and a valid
bearer token for `alice` injected into every request. The token is minted from the
same `scanner.toml` identities this project's scanner uses, and **verified against
`/auth/me` before the scan starts** — the adapter refuses to run unauthenticated.
This precaution was added after an early run silently scanned unauthenticated: the
`-z "-config replacer..."` mechanism drops everything after the first space in the
header value, a known ZAP defect, so `ZAP_AUTH_HEADER_VALUE` is used instead. The
run imported 20 specification URLs and executed 119 scan rules.

**OFFAT** was run from a pinned 0.19.4 install with the specification, the same
bearer token, and `--server` supplying the base URL (FastAPI emits no `servers`
block, without which OFFAT stops at parse time). The **assisted** profile additionally
supplies a generated test-data configuration declaring two actors (`alice`, `guest`)
and, for each, the endpoint patterns they must not reach — `/vulnerable/admin/` and
`/secure/admin/`. Both the vulnerable admin paths and their secure control twins are
listed, so the control twins get a genuine opportunity to produce a false positive
rather than being excluded from the test.

**This project's scanner** was run through the same harness as a subprocess, not
imported and called in-process, so its wall-clock figure carries the same kind of
startup cost the containerised competitors carry. It ran with its committed
configuration, meaning `allow_state_changing = false` — the safety default.

### 2.7 Repeatability

Every tool was run **five times**. Scanners are not guaranteed deterministic, and
"found three flaws" and "found three flaws on each of five runs" are different
claims.

---

## 3. Results

### 3.1 Detection accuracy, as run

*Table 1. Detection accuracy as run, against the ground-truth manifest.*

| Tool | Runs | TP | FP | TN | FN | Precision | Recall | F1 | Accuracy | FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| offat | 5 | 1 | 0 | 3 | 2 | 1.000 | 0.333 | 0.500 | 0.667 | 0.000 |
| offat-assisted | 5 | 1 | 0 | 3 | 2 | 1.000 | 0.333 | 0.500 | 0.667 | 0.000 |
| **scanner** | 5 | 2 | 0 | 2 | 1 | **1.000** | **0.667** | **0.800** | 0.800 | 0.000 |
| zap | 5 | 0 | 0 | 3 | 3 | — | 0.000 | — | 0.500 | 0.000 |

Every tool returned **identical results on all five runs**. No standard deviation is
quoted for these figures because none of them varied.

ZAP's precision and F1 are undefined rather than zero. It raised no authorization
findings at all, so there was nothing to be right or wrong about; reporting that as
a precision of 0.000 would be a different and false claim.

### 3.2 Detection accuracy, detection-only

*Table 2. Restricted to endpoints each tool actually probed.*

| Tool | Runs | TP | FP | TN | FN | Precision | Recall | F1 | Accuracy |
|---|---|---|---|---|---|---|---|---|---|
| offat | 5 | 1 | 0 | 3 | 2 | 1.000 | 0.333 | 0.500 | 0.667 |
| offat-assisted | 5 | 1 | 0 | 3 | 2 | 1.000 | 0.333 | 0.500 | 0.667 |
| **scanner** | 5 | 2 | 0 | 2 | 0 | **1.000** | **1.000** | **1.000** | **1.000** |
| zap | 5 | 0 | 0 | 3 | 3 | — | 0.000 | — | 0.500 |

Only this project's scanner differs between Tables 1 and 2, because only it declares
what it declined to probe. Its missing third true positive is the destructive
`DELETE /vulnerable/admin/documents/{document_id}`, which the committed safety policy
refuses to invoke. The detection logic is perfect on everything it was permitted to
reach; the as-run figure is what that policy costs. Quoting only the second would
overstate the tool, and quoting only the first would blame the detector for a safety
setting — so both are reported throughout.

### 3.3 Detection by vulnerability class

*Table 3. Detection by vulnerability class. See Figure 1.*

| Tool | BOLA Precision | BOLA Recall | BOLA F1 | BFLA Precision | BFLA Recall | BFLA F1 |
|---|---|---|---|---|---|---|
| offat | — | 0.000 | — | 1.000 | 0.500 | 0.667 |
| offat-assisted | — | 0.000 | — | 1.000 | 0.500 | 0.667 |
| **scanner** | **1.000** | **1.000** | **1.000** | 1.000 | 0.500 | 0.667 |
| zap | — | 0.000 | — | — | 0.000 | — |

This is the study's central result. Read the BOLA recall column: **every other tool
scores zero and this project's scanner scores 1.000.** On BFLA it is level with both
OFFAT profiles — and level for opposite reasons, which §4.4 takes up.

An aggregate F1 would have hidden this. A tool competent at one class and blind to
the other reports the same aggregate as a tool mediocre at both.

### 3.4 What each tool reported

*Table 4. Efficiency, disclosure and coverage. See Figures 2 and 3.*

| Tool | Requests | Duration (s) | Req per TP | Authz findings | Other-class | Off-spec | With evidence | Coverage |
|---|---|---|---|---|---|---|---|---|
| offat | 146 | 4.4 ± 0.8 | 146.0 | 1 | 1 | 0 | 100% | assumed |
| offat-assisted | 180 | 4.9 ± 0.5 | 180.0 | 1 | 1 | 0 | 100% | assumed |
| scanner | 97 | 6.2 ± 0.9 | 48.5 | 2 | 0 | 0 | 100% | reported |
| zap | not reported | 75.5 ± 24.8 | — | 0 | 24 ± 1 | 36 ± 0 | 57% | assumed |

ZAP's request count is reported as *not reported* rather than zero: it counts URLs,
not requests, and recording a URL total in a field named "requests" would make an
incomparable number look comparable.

**ZAP found sixty things and this scanner found two.** That comparison belongs in the
chapter. ZAP's findings — missing `X-Content-Type-Options`, absent
`Cross-Origin-Resource-Policy`, `Sec-Fetch-*` gaps, caching directives — are real
defects of classes this scanner does not look for at all. Its 36 off-spec findings
concern paths outside the declared API surface (`/latest/meta-data/`,
`/computeMetadata/v1/`, trailing-slash variants), which a specification-driven
scanner never visits.

Evidence quality separates the tools sharply: every authorization finding from this
scanner, OFFAT and OFFAT-assisted carries a reproducible request/response pair;
**57%** of ZAP's do. A finding that cannot be reproduced is a finding a developer
cannot act on.

ZAP is also the only tool with meaningful timing variance (75.5 ± 24.8 s, one run
reaching 118.8 s) and by far the slowest — roughly twelve times this scanner's
wall-clock for a target this size.

### 3.5 Capability comparison

*Table 5. Capability comparison. Burp Suite Community appears here only.*

| Capability | This scanner | OWASP ZAP | OFFAT | OFFAT (assisted) | Burp Community |
|---|---|---|---|---|---|
| Automated scanning | yes | yes | yes | yes | no (Pro only) |
| Consumes OpenAPI spec | yes | yes | yes | yes | manual import |
| Authenticated scanning | yes | yes | yes | yes | manual |
| Holds several identities at once | yes | no | no | two actors | manual |
| Discovers which objects exist | yes | no | no | no | manual |
| Learns object ownership | yes | no | no | no | manual |
| Attempts BOLA | yes | no | yes (fuzzed ids) | yes (fuzzed ids) | manual |
| Attempts BFLA | yes | no | partial | yes | manual |
| Needs policy supplied first | no | n/a | n/a | yes | n/a |
| Declares what it did not probe | yes | no | no | no | n/a |
| Evidence per finding | yes | yes | yes | yes | manual |
| Safety policy on destructive calls | yes | no | no | no | n/a |
| Licence | project | Apache-2.0 | MIT | MIT | proprietary, free tier |

---

## 4. Comparative analysis

### 4.1 Why a general-purpose scanner detects nothing here

ZAP executed **119 scan rules** against the testbed and passed every one. That list —
preserved verbatim in `bench_results/zap/zap-testbed-r01-stdout.txt` — is the clearest
available evidence of what this class of tool looks for: SQL injection, cross-site
scripting, path traversal, Log4Shell, template injection, a dozen kinds of
information disclosure, anti-CSRF tokens, cookie flags. **Not one of the 119 is a
rule for object-level or function-level authorization.**

The reason is structural rather than an oversight. Every rule in that list decides
whether a response is a defect by examining *the response itself* — does it contain a
SQL error, does it echo the injected script, is the header absent. An authorization
flaw has no such signature. `GET /vulnerable/documents/103` returning alice a
perfectly well-formed document owned by bob is indistinguishable, on inspection of
that response alone, from the same endpoint correctly returning alice her own
document. The defect exists only in the *relationship* between the caller's identity
and the object's owner, and a single-identity crawler holds no second observation to
compare against.

During the authenticated run, ZAP requested `/vulnerable/admin/users` carrying
alice's token — role `user` — and received HTTP 200 listing every account in the
system. The uvicorn log records it. ZAP reported nothing, because nothing in the
response distinguished it from an administrator legitimately listing accounts.

A second, independent limitation compounds this. ZAP probed
`/vulnerable/documents/10` and `/vulnerable/documents/8812013841085383890`. The
testbed's documents are 101–105. It never touched a real object, because a
specification states that a path takes an integer — it does not state which integers
exist, who owns them, or which pairing of caller and object would constitute a
violation. Even with perfect object identifiers ZAP would still have found nothing,
because no rule was looking; the two limitations are independent and should not be
allowed to hide behind one another.

### 4.2 Why a purpose-built API tester still misses object-level flaws

OFFAT is the fairer comparison and the more interesting result. It is an OWASP
project, built for APIs, and ships tests named for the OWASP API Top 10 including
BOLA. It records **one true positive** and no false positives.

Examining that true positive weakens it considerably. It comes from the rule
discussed in §2.3, whose stated basis is a missing `security` declaration in the
specification rather than any observed authorization violation, and which fired
equally on `/auth/me` — an endpoint returning its own caller's identity, behaving
exactly as designed. A rule that cannot distinguish a broken admin endpoint from a
correct identity endpoint has not detected an authorization flaw; it has noticed an
undocumented authentication scheme and happened to be right once.

OFFAT's actual BOLA tests ran — 8 and 18 test cases across the two variants — and
found nothing, for the same reason ZAP found nothing: they fuzz invented path
identifiers. Worse, the identifiers do not honour the declared parameter type. Given
an integer `document_id`, OFFAT sent `|:R%-nBT&:` and `'e1Dg_(B=q`, which FastAPI
rejected with **HTTP 422** before any authorization logic executed. Those requests
tested the request validator, not the access control.

The assisted profile is where the finding sharpens. OFFAT's two-actor Broken Access
Control test **did run** — the console records `User provided data will be used for
generating test cases` and `Checking for Broken Access Control` — and it changed
nothing: the assisted profile scores identically to the default. Three layers explain
why, and each is worth stating separately:

1. **The test requires the authorization policy as input.** It does not run at all
   unless the tester supplies, per actor, a list of endpoint patterns that actor must
   not reach. The tool must be told the answer before it can check it. A tester who
   already knows which endpoints each role must not reach has already done the
   analysis the tool is meant to perform.

2. **That policy is expressed per endpoint path**, so object-level rules cannot be
   written in it even in principle. "Alice may read document 101 and must not read
   document 103" concerns one endpoint,
   `GET /vulnerable/documents/{document_id}`. There is no place in the configuration
   to express it. Function-level rules are expressible; object-level rules are not.

3. **The test is a post-processing pass over requests already made**, not a fresh
   probe. Its six results were: two `DELETE` requests with garbage identifiers
   returning 422 and 404, two more returning 404, and — revealingly —
   `GET /vulnerable/admin/users` returning **404**, because what was actually sent was
   a trailing-slash mutation rather than the endpoint itself. The single request that
   would have demonstrated the BFLA, plain `GET /vulnerable/admin/users` as alice, was
   never issued by the actor-tagged test, despite that path being explicitly declared
   off-limits to both actors.

So OFFAT was given the credentials, the specification, and the authorization policy
itself, and its dedicated access-control test still had nothing to judge, because it
can only evaluate requests it already happened to make with invented identifiers.

### 4.3 Where the competitors are better

Three places, and they belong in the chapter.

**Breadth.** ZAP reported 60 findings to this scanner's 2. Missing security headers,
caching directives and `Sec-Fetch` gaps are genuine defects, and this scanner does not
look for any of them. A team running only this scanner would miss everything ZAP
found.

**Speed of setup.** Both competitors run against an arbitrary specification with no
per-target configuration beyond a token. This scanner requires `scanner.toml` to
declare its identities, their roles and their user identifiers before it can compare
anything — configuration that must be written per target.

**Maturity.** ZAP's 119 rules represent years of accumulated detection work. This
project implements two detectors.

The honest summary is not that this scanner is better. It is that it detects a class
of defect the others structurally cannot, and that the classes are complementary
rather than competing.

### 4.4 The two routes to a recall of 0.500

Both this scanner and OFFAT record BFLA recall of 0.500, and the identical number
conceals opposite causes.

This scanner missed `DELETE /vulnerable/admin/documents/{document_id}` because its
committed configuration sets `allow_state_changing = false` and it **declined to
invoke a destructive administrative operation**. It declared that decision in its
coverage block, which is why its detection-only recall is 1.000. Changing one
configuration line recovers the finding; the Module 2 full-permission run measured
exactly that, at F1 1.000.

OFFAT missed the same endpoint because its access-control test had no valid request
to judge, and missed the BOLA endpoint because object-level rules cannot be expressed
in its configuration at all. No setting recovers either.

One is a policy cost, disclosed and reversible. The other is a capability ceiling.
A results table that reported only the aggregate would present them as equivalent.

---

## 5. Validation

Accuracy is not the only thing that must be shown to be true.

### 5.1 Harness calibration against a known answer

Before any competitor was measured, the harness was run against a result already
established by other means. The scanner's accuracy had been measured in Module 2 by
`scanner evaluate`. `verify_bench_baseline.py` runs both paths over the same report
and compares all fourteen figures:

```
as-run           TP 2  FP 0  TN 2  FN 1  P 1.0  R 0.6667  F1 0.8   — all ok
detection-only   TP 2  FP 0  TN 2  FN 0  P 1.0  R 1.0     F1 1.0   — all ok

Calibration passed: the benchmark harness reproduces the scanner's own evaluation exactly.
```

An instrument is checked against a known sample before measuring unknown ones. Once
competitor numbers exist, a harness bug becomes indistinguishable from a finding
about a competitor.

### 5.2 Determinism

Five runs per tool, twenty runs total, **zero variation** in any accuracy figure. The
only quantity that varied materially was ZAP's wall-clock.

### 5.3 Fixture integrity

Every one of the twenty measurements was preceded by a check that all five declared
objects were present, and every run record carries `fixture: intact`. No measurement
was taken against a target a previous tool had modified.

### 5.4 Safety policy enforcement

The scanner's `allow_state_changing = false` default was verified to be honoured, not
merely configured: across all five runs it declined to invoke
`DELETE /vulnerable/admin/documents/{document_id}`, declared the omission with its
reason in the coverage block, and accepted the resulting false negative rather than
suppressing it. A safety control that reports a clean result is worse than no control;
this one costs a measurable 0.200 of F1 and says so.

### 5.5 Evidence reproducibility

100% of the authorization findings reported by this scanner carry evidence
identifiers resolving to the stored request/response pair that produced them, viewable
through the Module 3 dashboard's evidence viewer. Credentials are redacted at capture.

### 5.6 Automated test suite

**88 tests pass**, covering the detection engines, the finding model, the evaluation
logic, the platform API, the event bus, alert diffing and delivery, and the Module 4
normalisation and scoring layers. The scoring tests in particular are written as a
specification: `test_a_non_authorization_finding_is_not_a_false_positive` and
`test_reported_coverage_reproduces_the_as_run_versus_detection_gap` state the
fairness rules in executable form.

---

## 6. Threats to validity

Stated plainly, because a reviewer will find them anyway.

**The testbed was written by the author of the scanner.** This is the most serious
threat. It is mitigated by the secure control twins — every vulnerable endpoint has a
correctly implemented counterpart with identical path shape and response model, so a
detector that simply flagged everything would score a precision of 0.500, not 1.000 —
and by the fact that competitors were run on exactly the same target. It is not
eliminated. Evaluation against a third-party vulnerable API such as VAmPI or crAPI is
the single most valuable extension to this work and is recommended as future work.

**The graded set is small.** Six graded endpoints means each metric moves in steps of
roughly 0.167, and a single endpoint swings recall by 0.333. Conclusions about small
differences between tools are not supportable at this resolution; the conclusions
drawn here concern a complete presence/absence separation on the BOLA class, which is
robust to that coarseness.

**The competitors were configured by an interested party.** Every configuration is
reported in §2.6 and every invocation is recorded in the run files so a reader can
check. Against this: the authentication precondition, the generous classification
table, the assumed-complete coverage and the assisted OFFAT profile all cut against
this project's own results, and were added deliberately for that reason.

**One classification judgement affects one figure.** Crediting OFFAT's
missing-authentication rule as a BFLA claim (§2.3) is the difference between OFFAT
scoring F1 0.500 and F1 undefined with recall 0.000. The judgement, its reasoning and
its direction are recorded in `bench/classify.py` itself.

**A single target and a single platform.** All measurements were taken against one
FastAPI application on one Windows workstation. Timing figures in particular are not
portable.

**Burp Suite Community is not measured.** Its exclusion is argued in §1 rather than
assumed, but the comparison contains no commercial scanner, and commercial tools with
access-control testing add-ons exist.

**Schemathesis was planned and not run.** It would have supplied a third data point
for the specification-driven category. Its omission is noted rather than concealed.

---

## 7. Conclusions

**Objective 1 — build an automated scanner for BOLA and BFLA.** Met. The scanner
performs OpenAPI discovery, multi-identity authentication, object-corpus discovery,
and differential detection of both classes, with per-finding evidence.

**Objective 2 — measure its accuracy against a labelled ground truth.** Met. Precision
1.000, recall 0.667, F1 0.800 as run under the safety default; 1.000 across all three
on the endpoints it was permitted to probe; identical on five consecutive runs.

**Objective 3 — compare against existing tools.** Met. Against OWASP ZAP, OWASP OFFAT
in two configurations, and a documented capability assessment of Burp Suite Community,
on the same target, scored by the same code.

**Objective 4 — establish whether existing tools address this class of defect.** Met,
and the answer is the contribution. **On object-level authorization, every competing
tool measured scored a recall of 0.000 and this scanner scored 1.000.** The
explanation is not that the competitors are poorly implemented but that the class of
defect has no signature in any single response: it exists only in the relationship
between a caller's identity and an object's owner, and detecting it requires holding
several identities at once, discovering which objects exist and who owns them, and
comparing what each caller receives. No tool measured does all three.

A secondary conclusion concerns honesty of reporting. The distinction between what a
tool achieved and what it was permitted to attempt — the as-run and detection-only
figures — proved necessary rather than decorative: it is what separates this
scanner's BFLA recall of 0.500 from OFFAT's identical figure, one being a disclosed
policy cost and the other a capability ceiling.

---

## 8. Future work

1. **Evaluation on a third-party target.** VAmPI or OWASP crAPI, with a manifest in
   the same schema. This addresses the principal threat to validity and requires no
   change to the harness — only a second target entry in `bench.toml`.
2. **A harder graded set.** UUID identifiers rather than sequential integers; an
   endpoint that enforces ownership on read but not on update; nested ownership such
   as `/projects/{id}/documents/{id}`. These raise the metric resolution and probe
   detector quality rather than mere presence.
3. **Schemathesis and a commercial scanner** as additional entrants.
4. **Object-level policy expression.** The clearest gap identified in the competitors
   is that no configuration format among them can state an object-level rule. A
   declarative format for such policies would be a contribution in its own right.
5. **Reducing per-target configuration**, by inferring roles and ownership fields
   from observed behaviour rather than requiring them in `scanner.toml`.

---

## 9. Reproducing these results

From the repository root, with the testbed running and Docker available:

```powershell
.venv\Scripts\Activate.ps1
python -m uvicorn testbed.main:app --port 8010     # in its own terminal

python -m bench check                               # environment preflight
python -m bench resolve --target testbed            # 16/16 endpoint resolution
python -m bench run --target testbed --repeats 5    # all four entrants
python verify_bench_baseline.py                     # harness calibration
python -m bench tables --target testbed             # Tables 1-5
python -m bench charts --target testbed             # Figures 1-3
```

Evidence committed under `bench_results/`:

| Path | Contents |
|---|---|
| `runs/` | One normalised record per measurement: tool version, exact invocation, timings, every finding |
| `scores/` | One score document per run, including the disclosures and the coverage stamp |
| `native/` | This scanner's own reports, as the harness invoked it |
| `zap/` | ZAP's JSON reports and console output, including the 119-rule list |
| `offat/` | OFFAT's JSON reports and the generated actor configurations |
| `tables/` | Tables 1–5 as CSV, Markdown and LaTeX |
| `figures/` | Figures 1–3 as PNG |

Unlike `results/`, which is git-ignored, `bench_results/` is version-controlled: it is
the evidence behind this chapter, and evidence that exists on only one machine is not
evidence.
