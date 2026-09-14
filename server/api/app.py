"""HTTP API for the platform layer.

Everything built so far is reachable only from a terminal on this machine.
The dashboard cannot run a query, and neither can a teammate. This module
puts the stored scans behind HTTP so that a browser, a scheduled job, or the
Next.js front end in Phase D can all read the same data through one
interface.

This module owns the application object itself: cross-origin permission for
the dashboard, a health check that actually checks, and a metadata endpoint.
The endpoints that serve scans, findings, and evidence live in
``server.api.routes``; the endpoint that starts a scan lives in
``server.api.routes_jobs``; the aggregates a dashboard charts live in
``server.api.routes_metrics``. All three are attached below.

Two safety decisions, both inherited from the rest of the project:

* The server binds to loopback. This API serves a list of exploitable
  authorization flaws and the requests that prove them — the most
  attacker-useful document the project produces. The testbed and the database
  are already bound to 127.0.0.1, and the thing that indexes both should not
  be the one that reaches the network.

* The health check queries the database. A liveness probe that returns "ok"
  because the process is running, while the database it depends on is
  unreachable, reports health it has not verified. It answers 503 instead, so
  a monitor sees the outage.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from scanner import __version__ as scanner_version
from server import __version__ as server_version
from server.api.deps import get_session
from server.api.routes import router
from server.api.routes_events import router as events_router
from server.api.routes_jobs import router as jobs_router
from server.api.routes_metrics import router as metrics_router
from server.api.routes_monitors import router as monitors_router
from server.api.routes_alerts import router as alerts_router
from server.api.routes_reports import router as reports_router
from server.db import get_engine
from server.events import get_bus
from server.ingest import SUPPORTED_REPORT_SCHEMAS
from server.models import Evaluation, EvidenceRecord, Finding, Scan, ScanStatus, Target
from server.scheduler import get_scheduler
from server.settings import get_settings

API_TITLE = "API Vulnerability Scanner — Platform API"
API_DESCRIPTION = (
    "Read and control interface for stored BOLA/BFLA scans, their findings, "
    "and the evidence that supports them."
)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Start-up and shut-down hooks for the application.

    The monitor scheduler runs in this process, so it starts here and stops
    here. Tying it to the application's lifetime means there is no way to have
    a server that answers requests while silently not monitoring: either both
    are up or neither is.

    The engine is disposed on shut-down so that pooled connections are closed
    rather than left for the database to time out. The scheduler holds a
    connection on every tick, and a restart that abandoned its pool would
    slowly exhaust PostgreSQL's connection limit.
    """
    settings = get_settings()
    scheduler = get_scheduler()
    if settings.scheduler_enabled:
        scheduler.start()

    yield

    scheduler.stop()
    get_engine().dispose()


app = FastAPI(
    title=API_TITLE,
    description=API_DESCRIPTION,
    version=server_version,
    lifespan=lifespan,
)

# Routes live in their own modules and are attached here, so this file stays
# a description of the application rather than a list of handlers. They are
# separate modules because they differ in kind: one answers questions about
# stored records, one launches traffic at a target, one computes aggregates.
app.include_router(router)
app.include_router(jobs_router)
app.include_router(metrics_router)
app.include_router(monitors_router)
app.include_router(events_router)
app.include_router(alerts_router)
app.include_router(reports_router)

# The dashboard is served from a different port, which makes every request it
# sends cross-origin. Browsers block those unless the server names the origin
# it trusts. The list is configured rather than hard-coded, and deliberately
# not "*": this API answers with vulnerability findings, so any page in any
# tab being able to read it is not an acceptable default.
_settings = get_settings()
app.add_middleware(
    CORSMiddleware,
    allow_origins=_settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.get("/health", tags=["system"], summary="Liveness and database check")
def health(session: Session = Depends(get_session)) -> Any:
    """Report whether the service and its database are both usable.

    Returns 200 when the database answers, 503 when it does not. The counts
    are included because a health check that proves it read something is more
    convincing than one that proves only that it connected.
    """
    try:
        scans = session.scalar(select(func.count()).select_from(Scan))
        findings = session.scalar(select(func.count()).select_from(Finding))
    except SQLAlchemyError as exc:
        reason = str(exc).strip().splitlines()[0]
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "status": "degraded",
                "service": "api-vuln-platform",
                "version": server_version,
                "database": "unreachable",
                "detail": reason,
            },
        )

    return {
        "status": "ok",
        "service": "api-vuln-platform",
        "version": server_version,
        "database": "reachable",
        "scans": scans,
        "findings": findings,
        # Reported here because a platform that answers requests while its
        # scheduler is dead is not healthy, however well the API responds.
        "scheduler": get_scheduler().status(),
        # A non-zero dropped count means a subscriber could not keep up and
        # lost events. Surfaced rather than hidden: a dashboard showing a
        # stale picture should be diagnosable from the health endpoint.
        "events": get_bus().status(),
    } 


@app.get("/api/meta", tags=["system"], summary="What this deployment holds")
def meta(session: Session = Depends(get_session)) -> dict[str, Any]:
    """Describe the deployment: versions, targets, and stored volume.

    This is the endpoint the dashboard calls first. It tells the front end
    which schema versions the back end speaks, so a mismatch is reported as a
    version problem rather than surfacing as fields that silently render
    empty.
    """
    targets = session.scalars(select(Target).order_by(Target.base_url)).all()

    counts = {
        "targets": len(targets),
        "scans": session.scalar(select(func.count()).select_from(Scan)),
        "findings": session.scalar(select(func.count()).select_from(Finding)),
        "evidence": session.scalar(select(func.count()).select_from(EvidenceRecord)),
        "evaluations": session.scalar(select(func.count()).select_from(Evaluation)),
    }

    by_status = dict(
        session.execute(
            select(Scan.status, func.count()).group_by(Scan.status)
        ).all()
    )

    return {
        "service": "api-vuln-platform",
        "server_version": server_version,
        "scanner_version": scanner_version,
        "supported_report_schemas": sorted(SUPPORTED_REPORT_SCHEMAS),
        "counts": counts,
        "scans_by_status": {
            state.value: by_status.get(state, 0) for state in ScanStatus
        },
        "targets": [
            {
                "id": target.id,
                "base_url": target.base_url,
                "label": target.label,
                "first_seen_at": target.first_seen_at,
                "last_seen_at": target.last_seen_at,
            }
            for target in targets
        ],
    }