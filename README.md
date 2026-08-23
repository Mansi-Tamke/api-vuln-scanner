# Automated API Vulnerability Scanner & Near-Real-Time BOLA/BFLA Logic-Flaw Detection Engine

Final-year B.Tech (Cybersecurity) project.

## ⚠️ Security notice

This repository contains an **intentionally vulnerable API**. It exists solely as a
controlled research target for measuring authorization-flaw detection. It must not be
deployed publicly, exposed beyond loopback, or populated with real data. All accounts
and records are synthetic.

## Modules

| Module | Scope | Status |
|---|---|---|
| 1 | Vulnerable API testbed with paired secure controls and a ground-truth manifest | Complete |
| 2 | Scanner engine — endpoint discovery and BOLA/BFLA detection | Planned |
| 3 | Near-real-time detection and reporting interface | Planned |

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

| Username | Role | Owns |
|---|---|---|
| `admin` | admin | 105 |
| `alice` | user | 101, 102 |
| `bob` | user | 103, 104 |
| `guest` | guest | — |

Credentials are stored in plaintext by design: the testbed is a measurement
instrument, and any control beyond authorization would confound the results.

## Running it

### Docker (submission / demo)

```bash
docker compose up -d
docker compose ps          # wait for (healthy)
docker compose down
```

### Local (development)

```bash
python -m venv .venv
.venv\Scripts\Activate.ps1     # Windows PowerShell
python -m pip install -r requirements.txt
python -m uvicorn testbed.main:app --reload --port 8010
```

Interactive docs: <http://127.0.0.1:8010/docs>
OpenAPI spec (consumed by Module 2): <http://127.0.0.1:8010/openapi.json>

> Port 8010 is used because 8000 conflicts with Splunk Web on some development machines.

## Verification

```bash
python verify_testbed.py
```

Replays all 16 cases from `ground_truth.json` and exits non-zero on any mismatch.
Expected: `16/16 cases passed.`

## Ground truth

`ground_truth.json` is the authoritative answer key: every endpoint labelled
`vulnerable`, `secure` or `out_of_scope`, 16 test cases with expected status codes,
and the scoring definitions (TP / FP / TN / FN, precision, recall, F1) that Module 2
is graded against.

## Layout

```
api-vuln-scanner/
├── testbed/
│   ├── main.py          # app entry point, router registration
│   ├── models.py        # Role, User, PublicUser, Document
│   ├── store.py         # seeded users, documents, ownership map
│   ├── auth.py          # login, bearer tokens, identity resolution
│   ├── vulnerable.py    # intentionally flawed endpoints
│   └── secure.py        # secure control twins
├── ground_truth.json    # answer key
├── verify_testbed.py    # acceptance test
├── Dockerfile
└── docker-compose.yml
```

## Stack

Python 3.13 (container) / 3.14 (local), FastAPI, Uvicorn, Pydantic, Docker.