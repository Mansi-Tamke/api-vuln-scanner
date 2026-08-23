"""
Module 1 — Vulnerable API Testbed.

A deliberately insecure API used as a controlled, self-owned target for
BOLA/BFLA detection research. Each vulnerable endpoint is paired with a
secure "control twin" so scanner precision and recall can be measured
against a known ground truth.

WARNING: contains intentional authorization flaws. Never deploy this
service on a public network or with real user data.
"""

from fastapi import FastAPI

from testbed.auth import router as auth_router
from testbed.secure import router as secure_router
from testbed.vulnerable import router as vulnerable_router

app = FastAPI(
    title="Vulnerable API Testbed",
    description=(
        "Intentionally vulnerable API for authorization-flaw research. "
        "Local use only."
    ),
    version="0.1.0",
)

app.include_router(auth_router)
app.include_router(vulnerable_router)
app.include_router(secure_router)


@app.get("/health", tags=["system"])
def health() -> dict[str, str]:
    """Liveness probe used by Docker and by the scanner's target check."""
    return {
        "status": "ok",
        "service": "vulnerable-api-testbed",
        "version": "0.1.0",
    }