# Automated API Vulnerability Scanner & Near-Real-Time BOLA/BFLA Logic-Flaw Detection Engine

### A complete account of the project work, Modules 1 to 4

---

## 1. Where this started

Most vulnerability scanners are very good at finding things that look wrong. If a
response contains a SQL error message, or echoes back a `<script>` tag you injected,
or is missing a security header, a scanner can spot it by reading that one response.
That is what nearly every detection rule in every scanner we looked at does.

Broken authorization does not work like that.

Suppose an API returns you a document. The document is well-formed, the status code
is 200, the headers are fine, nothing about it looks wrong at all. Whether it is a
security defect depends entirely on a question the response cannot answer: does this
document belong to the person who asked for it? The same response is either correct
behaviour or a serious data breach, depending on who made the request. There is no
signature to match. There is nothing to grep for.

That gap is the reason for this project. OWASP puts Broken Object Level Authorization
at API1:2023 and Broken Function Level Authorization at API5:2023 — first and fifth
in their API Top Ten — and yet these are exactly the classes that automated tools
handle worst. We wanted to find out whether that was actually true, and if it was, to
build something that could do better.

The idea we settled on is simple to state. If a single response cannot tell you
whether authorization is broken, then compare two. Log in as several different users
at once. Ask the same endpoint the same question as each of them. Watch what comes
back. If a document that belongs to Bob arrives in Alice's hands with a 200 status,
you have not inferred a flaw from a pattern — you have observed one happening.

Turning that sentence into a working tool took four modules and most of a semester.

---

## 2. Module 1 — Building something honest to measure against

The first decision we made turned out to be the most important one, and it was not
about the scanner at all.

We could have pointed an early version of the scanner at a public vulnerable API and
declared victory when it found something. Plenty of student projects do. The problem
is that finding something proves almost nothing. A tool that reports every endpoint as
vulnerable will "find" every real flaw too, and look brilliant until someone counts
the false alarms. Without knowing the right answer in advance, you cannot tell a
careful detector from a loud one.

So before writing a single line of scanner code, we built a target whose answers we
already knew.

### The testbed

`testbed/` is a small FastAPI application with three deliberately broken endpoints.
`GET /vulnerable/documents/{id}` returns any document by its identifier without ever
checking who owns it. `GET /vulnerable/admin/users` lists every account in the system
to anyone who asks, with no role check. `DELETE /vulnerable/admin/documents/{id}`
deletes documents for anybody at all. The first is a textbook object-level flaw; the
other two are function-level.

The part we are most pleased with is what sits beside them. Every vulnerable endpoint
has a **secure control twin** — `/secure/documents/{id}`, `/secure/admin/users`,
`/secure/admin/documents/{id}` — with the same path shape, the same parameters, the
same response model, differing in one respect only: the authorization check is
present.

This is what makes accuracy measurable rather than assertable. A scanner that flagged
everything would score six findings, three of them against endpoints that are
correctly implemented. Its precision would be 0.500 and the number would say so. The
control twins are the false-positive trap, built in from the beginning.

There are four identities: an administrator, two ordinary users called Alice and Bob
who each own two documents, and a guest who owns nothing. Passwords are in plaintext
and published in the README. That is deliberate. The testbed is a measuring
instrument, and adding any security control beyond the authorization logic we are
studying would only contaminate the results.

One detail that mattered more than it should have: authentication is enforced
correctly everywhere. Every protected endpoint returns 401 to an anonymous caller,
and two of our test cases exist purely to prove it. If we had left authentication
weak as well, any finding could be explained away as "well, it wasn't logged in" —
and the whole study would be about the wrong thing. The flaws we injected are
authorization-only.

### The answer key

`ground_truth.json` is the file everything else in the project is graded against. It
labels every endpoint `vulnerable`, `secure` or `out_of_scope`, lists the five
documents and who owns each, and spells out sixteen concrete test cases: this actor,
this method, this path, this expected status, this expected verdict, and a sentence of
reasoning. It also writes down the scoring rules — what counts as a true positive, a
false positive, a true negative, a false negative — so that the definitions are fixed
in a file rather than in somebody's head.

`verify_testbed.py` replays all sixteen cases and exits non-zero if any of them
disagrees. It has been run at the end of every working session since, and it caught
two occasions where a change to the testbed quietly altered behaviour we depended on.

Module 1 closed with the testbed running in Docker, sixteen out of sixteen cases
passing, and the repository pushed to GitHub. We had nothing that could scan anything
yet, but we had something worth scanning and a way to know whether a scan was right.

**A note on the practicalities:** port 8000 was already taken by Splunk on the
development machine, so the testbed runs on 8010. Small thing, but it propagated into
every configuration file in the project, and it is the kind of detail that costs an
afternoon if you discover it late.

---

## 3. Module 2 — The scanner itself

### Working out what "multi-identity" actually means

The scanner lives in `scanner/`, driven by a `scanner.toml` file that declares the
target, the login endpoint, and the identities to use. The pipeline is: authenticate
everybody, read the OpenAPI document to find out what endpoints exist, work out which
objects exist and who owns them, then run two detection engines over that picture.

Authentication came first because nothing else works without it. `scanner/auth.py`
logs in as all four identities, verifies each token against `/auth/me`, and keeps them
all live for the duration of the scan. That last part is the whole trick. Every other
tool we later benchmarked carries one identity at a time.

Then discovery. `scanner/spec.py` parses the OpenAPI document into an inventory of
operations, classifying which ones address objects (they have a path parameter) and
which ones look like privileged functions (`/admin/` in the path, or a destructive
method). `scanner/corpus.py` goes further and does something none of the competitors
attempt: it probes candidate identifiers with each identity and builds a map of which
objects actually exist and who the API says owns them. A specification tells you that
`document_id` is an integer. It does not tell you that documents 101 to 105 exist,
that 101 belongs to Alice, or that asking for 103 as Alice would be a violation. That
knowledge has to be discovered, and discovering it is most of the work.

### The BOLA engine

With the ownership map in hand, object-level detection becomes almost obvious. For
each object-addressing endpoint, ask for an object as somebody who does not own it. If
the response is a 200 carrying an owner field that disagrees with the caller's own
identity, that is a finding.

We added one requirement before rating such a finding as high confidence: a **control
request by the actual owner** must succeed first. Without it, a 200 could mean the
object does not exist and the API returns something generic, or that the endpoint is
broken in some unrelated way. With it, both alternative explanations disappear. The
owner can read it, a non-owner can also read it, and the difference is the defect.

### The BFLA engine, and the bug we are glad we found

Function-level detection went wrong in an instructive way.

Our first version tried to be clever. It would infer which callers were privileged by
watching who succeeded, then flag cases where an unprivileged caller succeeded too.
It ran, it produced no errors, and it never reported a single finding — on a testbed
we had deliberately broken.

The reason took us a while to see, and it is worth writing down. If you define
"privileged" as "the callers who succeed", then on a vulnerable endpoint *everybody*
succeeds, so everybody is privileged, so nobody is violating anything. The definition
made the very thing we were looking for impossible to express. It was not a coding
error. It was a logical one, and no amount of debugging the code would have found it.

The fix was to stop inferring and start declaring. `scanner.toml` now names which
roles the target treats as privileged, under `[detection].privileged_roles`. That
declaration is then corroborated at scan time: if a role we declared privileged is
actually refused by an endpoint, we drop it for that endpoint rather than trusting the
config blindly. Declared, then checked.

We mention this at length because it is the single most useful thing we learned about
building detectors. A detector whose definitions make the defect unrepresentable will
run cleanly forever and find nothing, and it will look exactly like a detector on a
secure target.

### Evidence, and refusing to be silent

Every request the scanner makes is written to a JSONL evidence log with an identifier,
and every finding carries the identifiers of the exchanges that produced it.
Credentials are redacted at capture. This means any finding can be traced back to the
raw request and response that justified it, which matters when a developer asks "are
you sure?" and matters more when an examiner does.

The other thing the report carries is a **coverage block**: a list of endpoints the
scanner decided not to probe, with reasons. This exists because of a problem we only
noticed while writing the evaluation logic. An endpoint that was never tested produces
no finding — which is outwardly identical to an endpoint that was tested and cleared.
Counting the first as a true negative would credit the scanner for work it declined to
do.

So `scanner/evaluate.py` reports two sets of figures. **As-run** accuracy is what the
scan actually achieved. **Detection-only** accuracy is what the logic achieves on the
endpoints it was permitted to reach. Quoting only the second flatters the tool;
quoting only the first blames the detector for a safety setting. We report both,
everywhere, and that decision ended up mattering a great deal in Module 4.

### What Module 2 measured

Against the testbed, with the committed configuration (which refuses to invoke
destructive operations):

- **Precision 1.000, recall 0.667, F1 0.800** as run
- **Precision 1.000, recall 1.000, F1 1.000** on the endpoints it was allowed to probe

The missing third is the DELETE endpoint, which the safety policy declines to touch.
Turning that policy off recovers it, and we measured that too: 1.000 across the board.
We kept the cautious setting as the committed default, because a security tool that
deletes your data by default is a bad tool even when it is a accurate one.

Thirty-two tests passing at the close of Module 2.

---

## 4. Module 3 — Turning a script into a system

A command-line scanner that prints findings is a useful thing. It is not yet something
a team could run continuously, and the project brief asked for near-real-time
detection, so Module 3 built the platform around it.

This module was the largest by volume and the least surprising intellectually, which
is a polite way of saying it was a lot of careful work with few revelations. A few
pieces are worth describing.

### Storage and ingestion

`server/` holds a PostgreSQL schema of ten tables — targets, scans, findings,
observations, evidence, evaluations, monitors, alert rules, alert deliveries — managed
with SQLAlchemy and migrated with Alembic. Reports are ingested by content hash, so
loading the same report twice is a no-op rather than a duplicate. The database runs in
Docker on port 5433, because 5432 was occupied by another Postgres installation.

A small naming decision saved us grief: the package is called `server/`, not
`platform/`. Python has a standard library module called `platform`, and shadowing it
breaks imports in ways that are confusing to diagnose.

### The API and the dashboard

A FastAPI backend on port 8020 exposes scans, findings, observations and evidence,
with a `POST /api/scans` endpoint that returns 202 in about thirty milliseconds and
runs the scan in the background. The Next.js dashboard on port 3000 gives an overview
page, a scan history, per-scan and per-finding detail, an evidence viewer that shows
the actual request and response behind any observation, and a live panel fed by
server-sent events.

Two details from this stretch that cost real time:

The scan-to-scan comparison needs **four outcomes, not three**. A finding present in
an old scan and absent from a new one is not necessarily fixed — the new scan might
simply not have probed that endpoint. So the diff reports *new*, *persisting*,
*fixed*, and *not tested*, and it only calls something fixed if the later scan's
coverage block proves it looked. The same logic drives the alert engine, extracted
into one module so the two can never disagree.

Alert de-duplication uses a **partial unique index** rather than a plain one:
`UNIQUE (rule_id, dedupe_key) WHERE resolved_at IS NULL`. With a plain unique
constraint, a defect that was fixed and then reintroduced would never alert again,
because the old row would still be blocking it. Marking a delivery resolved re-arms
the alert. That distinction is invisible until the day it matters, and then it is the
difference between a working alerting system and a silent one.

Module 3 closed with sixty-four tests passing, HTML, JSON and PDF reports generated
from the database, and the whole stack running under Docker Compose.

---

## 5. Module 4 — Finding out whether any of it mattered

Everything up to this point established that our scanner works. None of it established
that it was worth building. If OWASP ZAP already detects these flaws, then Modules 1
to 3 are an exercise rather than a contribution.

Module 4 was designed to find that out honestly, and honesty turned out to require
more machinery than the measuring itself.

### The problem with benchmarking your own tool

We are not a neutral party. We wrote the scanner, we wrote the testbed, and we chose
how to configure the competition. A reader is entitled to assume the result is rigged
unless the method makes rigging difficult.

So the benchmark harness in `bench/` was built around four commitments, each made
before any competitor was run.

**One scorer, every tool.** `bench/score.py` does not implement scoring. It imports
the same functions from `scanner/evaluate.py` that produced the Module 2 numbers.
There is exactly one definition of a true positive in the entire project. We could
have written a second scorer that followed "the same rule" — and it would have
drifted, invisibly, in whichever direction we happened to be looking when we wrote it.
Sharing the function removes the possibility instead of managing it.

**Every tool's output translated the same way.** Each tool names endpoints
differently: ours uses the OpenAPI template, ZAP reports full URLs with query strings,
OFFAT reports bare paths. The ground truth is keyed by template, so our output already
matched and theirs did not. Left alone, a competitor that found a real flaw would
score zero for it and we would have manufactured our own result without lying once.
`bench/normalize.py` maps every tool's endpoints back to templates, including ours, so
that any bug in the translator damages our row first.

**Nothing is quietly discarded.** Findings whose endpoint cannot be resolved are kept,
counted and reported in a separate column. Throwing away a competitor's output is the
same offence as mis-matching it, only harder to notice.

**Only authorization claims are graded.** When ZAP reports a missing
`Content-Security-Policy` header on one of our secure endpoints, that is not a false
positive. It never claimed there was an authorization flaw. Counting it as one would
have inflated our precision for no defensible reason. Those findings go into an
"other classes" column instead — a column where, as it turns out, ZAP comfortably
beats us.

### Checking the instrument before using it

Before measuring anything unknown, we measured something we already knew.
`verify_bench_baseline.py` runs our scanner through the new harness and compares the
result against what `scanner evaluate` said weeks earlier. All fourteen figures match
exactly.

This is the ordinary practice of calibrating an instrument against a known sample, and
it matters because of timing. Once competitor numbers exist, a bug in the harness and
a genuine finding about a competitor look identical. Catching it first was cheap;
catching it later would have been impossible.

### Giving the competition a fair fight

We benchmarked OWASP ZAP, OWASP OFFAT in two configurations, and assessed Burp Suite
Community qualitatively.

**Burp Suite Community is not in the accuracy tables at all**, and that is a
deliberate call rather than an oversight. Its automated scanner is a Professional-only
feature; Community Edition gives you a proxy, Repeater and Intruder, all of them
manual. Running it and recording a zero would measure the licence tier, not the tool.
It appears in the capability comparison with that stated plainly, which we think is
more defensible than a fake zero.

**ZAP** was given every advantage we could give it: the OpenAPI specification imported
so it never had to guess the attack surface, the alpha rule set enabled — its widest
policy — and a valid bearer token for Alice injected into every request.

That last part nearly went badly wrong, and the story is worth telling. Our first
authenticated run used ZAP's Replacer add-on to set the header, and it produced a
clean result: no authorization findings. It looked exactly like the finding we
expected. Then we checked whether ZAP had actually been authenticated, and found that
`/auth/me` — an endpoint that takes no parameters and cannot fail for any other reason
— had returned a 4xx. The Replacer had dropped everything after the space in
`Bearer <token>`, a known ZAP defect. ZAP had scanned an API that locked it out at the
door, found nothing, and reported that as normal.

We would have published that. The output was indistinguishable from a real result.

So the ZAP adapter now mints a token, verifies it against `/auth/me` before the scan
starts, and refuses to run at all if it fails. An unauthenticated competitor run is
now impossible to create by accident. That episode is also why the fixture guard
described below exists: we stopped trusting that things had worked and started
checking.

**OFFAT** is the fair head-to-head, and we spent more effort on it than on ZAP. It is
an OWASP project, built specifically for APIs, it consumes OpenAPI documents, and it
ships a test named for BOLA. If anything was going to beat us, this was it.

We ran it twice. Once out of the box. Once with a test-data configuration supplied
that activates its two-actor "Broken Access Control" test, which never runs without
one. Reporting only the default run would have understated it; reporting only the
assisted run would have overstated it, since nobody scanning an unfamiliar API has
that file to hand. Both are in the tables.

### Keeping the target honest between runs

Partway through, we noticed something that would have ruined the whole study.

Several of these tools issue DELETE requests, and our testbed holds its documents in
memory. If one tool deletes documents 101 to 105, the next tool scans an empty API and
finds nothing — and reports that as a clean result, for reasons having nothing to do
with the tool.

`bench/fixture.py` now checks that every object the ground truth declares is still
present before **every single measurement**, and stops the run naming what is missing
if any has gone. All twenty measurements in the final results carry `fixture: intact`
in their run record.

### Repeating everything

Each tool was run five times. "Found three flaws" and "found three flaws on each of
five consecutive runs" are different claims, and only the second belongs in a paper.
Every tool produced identical accuracy figures on all five runs.

---

## 6. What the numbers turned out to be

| Tool | TP | FP | TN | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| **Our scanner** | 2 | 0 | 2 | 1 | 1.000 | 0.667 | **0.800** |
| OWASP ZAP | 0 | 0 | 3 | 3 | — | 0.000 | — |
| OWASP OFFAT | 1 | 0 | 3 | 2 | 1.000 | 0.333 | 0.500 |
| OFFAT (assisted) | 1 | 0 | 3 | 2 | 1.000 | 0.333 | 0.500 |

Restricted to endpoints each tool actually probed, ours reaches 1.000 on precision,
recall and F1. ZAP's precision and F1 are undefined rather than zero, because it
raised no authorization findings at all — there was nothing to be right or wrong
about, which is a different statement from being wrong.

Broken out by class, the picture is starker:

| Tool | BOLA recall | BFLA recall |
|---|---|---|
| **Our scanner** | **1.000** | 0.500 |
| OWASP ZAP | 0.000 | 0.000 |
| OWASP OFFAT | 0.000 | 0.500 |
| OFFAT (assisted) | 0.000 | 0.500 |

That BOLA column is the result. Not a narrow win — a complete separation.

### Why ZAP finds nothing

ZAP ran **119 scan rules** against our testbed and passed every one. That list is
saved verbatim in the repository, and it is the clearest evidence we have of what this
class of tool looks for: SQL injection, cross-site scripting, path traversal,
Log4Shell, template injection, a dozen flavours of information disclosure, anti-CSRF
tokens, cookie flags. Not one of the 119 concerns object-level or function-level
authorization.

During the authenticated run, ZAP requested `/vulnerable/admin/users` carrying Alice's
token — role `user`, not admin — and received a 200 listing every account in the
system. Our uvicorn log recorded it happening. ZAP said nothing, because nothing about
that response distinguished it from an administrator legitimately listing accounts.

There is a second, independent limitation. ZAP probed `/vulnerable/documents/10` and
`/vulnerable/documents/8812013841085383890`. Our documents are 101 to 105. It never
touched a real object, because a specification says a path takes an integer — it does
not say which integers exist or who owns them. We are careful to keep these two
limitations separate in the write-up: even with perfect identifiers, ZAP would still
have found nothing, because no rule was looking.

### Why OFFAT, which does look, still misses

OFFAT records one true positive. Examining it weakens it considerably.

It comes from a rule that OFFAT's console calls "Missing Authorization" but its result
records call "Missing Authentication Test", and what the rule actually keys on is the
absence of a `security` block in the specification combined with a success status. It
fired on `/auth/me` too — an endpoint returning its own caller's identity, behaving
exactly as designed. A rule that cannot distinguish a broken admin endpoint from a
correct identity endpoint has not detected an authorization flaw. It noticed an
undocumented authentication scheme and happened to be right once.

We credited it anyway, because our classification table was written before we saw any
results with a stated policy of resolving ambiguity in the competitor's favour, and
abandoning that policy at the exact moment it cost us a point would be the opposite of
a fair benchmark.

OFFAT's actual BOLA tests ran — twenty-six test cases across two variants — and found
nothing, for the same reason as ZAP: invented identifiers. Worse, the identifiers do
not respect the declared parameter type. Given an integer `document_id`, OFFAT sent
`|:R%-nBT&:`, which FastAPI rejected with **422** before any authorization logic ran.
That request tested our input validator, not our access control.

The assisted run is where it gets interesting. OFFAT's two-actor test definitely ran —
the console says so — and changed nothing. Three reasons, and each is separate:

First, **the test needs the authorization policy as input**. It does not run unless
you supply, per actor, a list of endpoint patterns that actor must not reach. You have
to tell the tool the answer before it will check it. Anyone who can write that list
has already done the analysis the tool is supposed to perform.

Second, **that list is scoped to endpoint paths**, so object-level rules cannot be
written in it even in principle. "Alice may read document 101 and must not read
document 103" is one endpoint. There is nowhere in the configuration to put it.

Third, **the test is a post-processing pass over requests already made**, not a fresh
probe. Its six results were two DELETEs with garbage identifiers returning 422 and
404, two more returning 404, and — revealingly — `GET /vulnerable/admin/users`
returning 404, because what was actually sent was a trailing-slash mutation rather
than the endpoint itself. The single request that would have demonstrated the flaw,
plain `GET /vulnerable/admin/users` as Alice, was never issued by that test, despite
us explicitly declaring that path off-limits to both actors.

So OFFAT was handed the credentials, the specification, and the authorization policy,
and its dedicated access-control test still had nothing to judge.

### Where we lose

ZAP reported **sixty findings to our two**. Missing `X-Content-Type-Options`, absent
`Cross-Origin-Resource-Policy`, `Sec-Fetch` gaps, caching directives, and thirty-six
findings on paths outside our declared API surface entirely. Those are real defects,
of classes our scanner does not look for at all. A team running only our scanner would
miss every one of them.

Both competitors also run against an arbitrary API with nothing but a token, whereas
ours needs `scanner.toml` to declare identities, roles and user identifiers before it
can compare anything. And ZAP's 119 rules represent years of accumulated detection
work against our two engines.

The honest summary is not that our scanner is better. It detects a class of defect the
others structurally cannot, and the classes are complementary rather than competing.

### The two ways to score 0.500

One result we are glad we can explain. Our scanner and OFFAT both record BFLA recall
of 0.500, and the identical number hides opposite causes.

We missed the destructive DELETE endpoint because our committed configuration refuses
to invoke destructive operations, and we declared that decision in the coverage block
— which is why our detection-only recall is 1.000. One configuration line recovers it.

OFFAT missed the same endpoint because its access-control test had no valid request to
judge, and missed the BOLA endpoint because object-level rules cannot be expressed in
its configuration at all. No setting recovers either.

One is a disclosed, reversible policy cost. The other is a capability ceiling. A table
reporting only the aggregate would have presented them as the same thing.

---

## 7. The things that went wrong

A project report that reads as though everything worked first time is not much use to
anyone, so here are the ones that cost us real time.

**The BFLA logic bug**, described above — the detector that could not represent the
defect it was looking for. Days, and the code was never at fault.

**ZAP's silently unauthenticated scan.** Caught only because we went looking for
evidence that authentication had worked, rather than assuming it from a clean-looking
result.

**OFFAT would not start**, because it requires a `servers` block in the OpenAPI
document and FastAPI does not emit one. The fix was a `--server` flag. We class this
as a configuration quirk rather than a capability gap, and say so in the results, the
same way we treat ZAP's header problem.

**OFFAT crashed on an emoji.** It decorates its summary table with a tick and a bug
character, and when our harness captured its output through a pipe, Windows defaulted
the encoding to a legacy code page that has neither. It died after writing its report
but before finishing the table. We force UTF-8 and, as a belt-and-braces measure,
accept a non-zero exit when the report exists and parses — recording the anomaly in
the run notes rather than hiding it.

**Tools deleting our fixture**, which led to the integrity guard.

**PowerShell quoting**, repeatedly. It mangles escaped quotes passed to `curl.exe`, so
all our POST examples use `Invoke-RestMethod` with a hashtable piped through
`ConvertTo-Json`. A `>` redirect also wrote `requirements.txt` with a byte-order mark
that made pip read the first package name as `﻿annotated-doc`. Both are now
documented in the README so the next person does not rediscover them.

**Five files named `page.tsx`.** The Next.js App Router names every route file the
same thing, and pasted code landed in the wrong one more than once. The fix is
behavioural: check the editor breadcrumb before pasting.

---

## 8. What we would do differently, and what is left

The most serious weakness in this work is one we cannot engineer away: **we wrote both
the testbed and the scanner**. The control twins mitigate it — a tool that flagged
everything would score 0.500 precision, not 1.000 — and every competitor ran against
exactly the same target. But a reviewer's first question will be whether we built a
target our own detector happens to pass, and the only real answer is to run the same
benchmark against somebody else's vulnerable API. VAmPI or OWASP crAPI would do it,
and the harness needs nothing but a second entry in `bench.toml`. If we had one more
week, that is where it would go.

**The graded set is small.** Six graded endpoints means each metric moves in steps of
about 0.167, and one endpoint swings recall by a third. Our conclusions concern a
complete presence/absence separation on the BOLA class, which survives that
coarseness, but nothing finer would.

**We configured the competition**, which is a conflict of interest we can only manage
by disclosure. Every invocation is recorded in the run files. Against it: the
authentication precondition, the generous classification table, the assumed-complete
coverage for competitors and the assisted OFFAT profile all cut against our own
numbers, and we added each one deliberately for that reason.

**One judgement call moves one figure.** Crediting OFFAT's missing-authentication rule
is the difference between it scoring F1 0.500 and scoring nothing. The reasoning is
written into `bench/classify.py` itself rather than left in a conversation.

**Schemathesis was planned and dropped** for time, along with a harder testbed and a
benchmark page on the dashboard. All are noted as future work.

The extension we would most like to pursue came out of the analysis rather than the
plan. The clearest common gap across every tool we measured is that **no configuration
format among them can express an object-level authorization rule**. They can say "this
role must not reach this path". None can say "this user may read this object and not
that one". A declarative format for object-level policy, and a detector driven by it,
would be a contribution in its own right.

---

## 9. Where it ended up

Four modules, eighty-eight passing tests, and a repository where every number in the
report traces back through a score document to a run record to the exact command that
produced it.

The scanner detects both classes it was built for, at precision 1.000 and recall 1.000
on everything it is permitted to probe, identically on five consecutive runs. It runs
continuously, stores its findings, streams them live, alerts on new ones without
repeating itself, and produces HTML, JSON and PDF reports. And when measured against
the tools a practitioner would actually reach for, it detects an entire class of
defect that none of them found — not because they are badly built, but because finding
it requires holding several identities at once, learning which objects exist and who
owns them, and comparing what each caller receives. None of the tools we measured does
all three.

If we had to reduce the whole project to one sentence, it would be this: a single
response cannot tell you whether authorization is broken, and every tool that tries to
read the answer off one response will keep missing the most common API vulnerability
there is.
