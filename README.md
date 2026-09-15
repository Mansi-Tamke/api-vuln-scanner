# Automated API Vulnerability Scanner & Near-Real-Time BOLA/BFLA Logic-Flaw Detection Engine

Final-year B.Tech (Cybersecurity) project.

Broken object-level and function-level authorization (OWASP API1:2023 and API5:2023)
are the two most consistently reported API defect classes, and the two that
general-purpose vulnerability scanners are least able to find. This project builds a
scanner that detects them by multi-identity behavioural comparison, measures its
accuracy against a labelled ground truth, and benchmarks it against existing tools on
the same target under the same scoring rule.

## ⚠️ Security notice

This repository contains an **intentionally vulnerable API**. It exists solely as a
controlled research target for measuring authorization-flaw detection. It must not be
deployed publicly, exposed beyond loopback, or populated with real data. All accounts
and records are synthetic, and the credentials below are published deliberately.

## Modules

| Module | Scope | Status |
|---|---|---|
| 1 | Vulnerable API testbed with paired secure controls and a ground-truth manifest | Complete |
| 2 | Scanner engine — OpenAPI discovery, multi-identity auth, BOLA/BFLA detection, accuracy evaluation | Complete |
| 3 | Platform — PostgreSQL, REST API, monitor scheduler, SSE stream, alerting, reports, dashboard | Complete |
| 4 | Comparative evaluation against OWASP ZAP, OWASP OFFAT and Burp Suite Community | Complete |

**Results:** [`docs/module4-results.md`](docs/module4-results.md) — the comparative
evaluation, validation, threats to validity and conclusions.

## Headline result

Measured over five runs per tool against the same testbed, scored by the same code:

| Tool | BOLA recall | BFLA recall | Precision | F1 |
|---|---|---|---|---|
| **This scanner** | **1.000** | 0.500 | 1.000 | 0.800 |
| OWASP ZAP | 0.000 | 0.000 | — | — |
| OWASP OFFAT | 0.000 | 0.500 | 1.000 | 0.500 |
| OFFAT (assisted) | 0.000 | 0.500 | 1.000 | 0.500 |

On the endpoints it was permitted to probe, this scanner reaches precision, recall and
F1 of 1.000; the as-run figure of 0.800 is what its safety policy costs by declining
to invoke a destructive administrative endpoint. Both figures are reported throughout.
Full tables, figures and analysis in `docs/module4-results.md`.

## Layout

```
api-vuln-scanner/
├── testbed/         # Module 1: the intentionally vulnerable API
├── scanner/         # Module 2: discovery, auth, BOLA/BFLA engines, evaluation
├── server/          # Module 3: database, REST API, scheduler, alerts, reports
├── dashboard/       # Module 3: Next.js interface
├── bench/           # Module 4: the comparative benchmark harness
├── tests/           # 88 tests across all four modules
├── ground_truth.json      # the answer key Modules 2 and 4 are scored against
├── scanner.toml           # scanner configuration (target, identities, policy)
├── bench.toml             # benchmark configuration (tools, targets, repeats)
├── bench_results/         # committed evidence behind the results chapter
└── docs/module4-results.md
```

## Module 1 — Testbed

Every vulnerable endpoint has a **secure control twin**: identical path shape,
parameters and response model, differing only in whether the authorization check is
present. Findings raised against a `/secure/` endpoint are false positives by
definition, which is what makes precision and recall measurable.

| Endpoint | Method | Label | Class |
|---|---|---|---|
| `/vulnerable/documents/{id}` | GET | vulnerable | BOLA (API1:2023) |
| `/secure/documents/{id}` | GET | secure | BOLA control |
| `/vulnerable/admin/users` | GET | vulnerable | BFLA (API5:2023) |
| `/secure/admin/users` | GET | secure | BFLA control |
| `/vulnerable/admin/documents/{id}` | DELETE | vulnerable | BFLA (API5:2023) |
| `/secure/admin/documents/{id}` | DELETE | secure | BFLA control |
| `/auth/login`, `/auth/me`, `/health` | — | out of scope | not graded |

Authentication is correctly enforced on every protected endpoint. The injected flaws
are **authorization-only**, so missing authentication is not a confounding variable.

### Identities

| Username | Password | Role | Owns |
|---|---|---|---|
| `admin` | `admin123` | admin | 105 |
| `alice` | `alice123` | user | 101, 102 |
| `bob` | `bob123` | user | 103, 104 |
| `guest` | `guest123` | guest | — |

Credentials are stored in plaintext by design: the testbed is a measurement
instrument, and any control beyond authorization would confound the results.

## Module 2 — Scanner

```powershell
python -m scanner check-config      # validate scanner.toml
python -m scanner login             # authenticate every identity
python -m scanner inventory         # operations from the OpenAPI document
python -m scanner discover          # which objects exist and who owns them
python -m scanner scan              # both engines, one report
python -m scanner evaluate          # score the report against ground_truth.json
```

Exit codes: `0` clean, `1` findings present, `2` configuration error, `3` target
unreachable, `4` authentication failed, `5` discovery failed, `6` no objects, `7`
evaluation failed.

The scanner reports a **coverage block** declaring which endpoints it declined to
probe and why, so an endpoint that was never tested is never silently counted as a
true negative. That is what makes the as-run and detection-only figures distinct.

## Module 3 — Platform

```powershell
docker compose up -d                # PostgreSQL on 127.0.0.1:5433
python -m server.check              # verify database connectivity
python -m server.api                # REST API on 127.0.0.1:8020
cd dashboard; npm run dev           # dashboard on http://localhost:3000
```

The dashboard must run on port 3000 — the API's CORS list names only that origin.

## Module 4 — Comparative benchmark

```powershell
python -m pip install -r requirements-bench.txt
python -m bench check                            # preflight: Docker, target, answer key
python -m bench resolve --target testbed         # verify endpoint resolution, 16/16
python -m bench run --target testbed --repeats 5 # every enabled tool
python verify_bench_baseline.py                  # harness calibration
python -m bench tables --target testbed          # Tables 1-5 as CSV/MD/LaTeX
python -m bench charts --target testbed          # Figures 1-3 as PNG
```

OFFAT installs into its own environment, because it pins versions that conflict with
this project's:

```powershell
python -m venv .venv-offat
.venv-offat\Scripts\python.exe -m pip install offat==0.19.4
```

ZAP runs from the pinned container image named in `bench.toml`; Docker Desktop must
be running. Containerised tools reach the testbed at `host.docker.internal:8010`, not
`127.0.0.1:8010` — inside a container the loopback address is the container itself.

## Running the testbed

### Docker (submission / demo)

```powershell
docker compose up -d
docker compose ps          # wait for (healthy)
docker compose down
```

### Local (development)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn testbed.main:app --port 8010
```

Interactive docs: <http://127.0.0.1:8010/docs>
OpenAPI spec: <http://127.0.0.1:8010/openapi.json>

> Port 8010 is used because 8000 conflicts with Splunk Web on some development machines.

## Verification

```powershell
python verify_testbed.py            # replays all 16 ground-truth cases: 16/16
python verify_bench_baseline.py     # benchmark harness agrees with scanner evaluate
python -m pytest -q                 # 88 tests
```

## Ground truth

`ground_truth.json` is the authoritative answer key: every endpoint labelled
`vulnerable`, `secure` or `out_of_scope`, sixteen test cases with expected status
codes, and the scoring definitions (TP / FP / TN / FN, precision, recall, F1) that
both Module 2 and Module 4 are graded against. **No tool in the comparison is scored
by code written for it** — `bench/score.py` imports the same scoring functions
`scanner/evaluate.py` uses.

## Stack

Python 3.13 (container) / 3.14 (local), FastAPI, Uvicorn, Pydantic, SQLAlchemy,
Alembic, PostgreSQL 17, Next.js 16, Docker, pytest, matplotlib.
