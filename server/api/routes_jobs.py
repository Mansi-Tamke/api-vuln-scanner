"""Control endpoints: request a scan, then watch the job it created.

Everything in ``routes.py`` answers questions about work already done. These
two endpoints *cause* work, which makes them different in kind, and they are
kept in their own module so that difference is visible in the file layout
rather than buried in a list of handlers.

The response is 202 Accepted, not 200 OK. 200 would claim the scan is
finished; 202 says the request was accepted and the result will exist later.
The ``Location`` header names where to look.

**A note for the report's limitations section.** This endpoint launches
authenticated, potentially state-changing traffic at whatever host
scanner.toml names, and there is no authentication in front of it. That is
acceptable only because the API binds to loopback, so nothing outside this
machine can reach it. Any deployment that changed the bind address would need
authentication before this endpoint, not after.
"""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, HTTPException, Response, status
from pydantic import BaseModel, Field

from server.jobs import JobConflict, JobState, ScanJob, get_registry
from server.settings import get_settings

router = APIRouter(prefix="/api", tags=["jobs"])


class ScanRequest(BaseModel):
    """What a caller may choose when asking for a scan.

    Deliberately narrow. A caller cannot supply a target URL or credentials:
    those come from scanner.toml, a file in the repository that a person
    edited on purpose. An API that accepted an arbitrary target would be a
    service for scanning other people's systems, reachable by anything that
    could reach this port.
    """

    evaluate: bool = Field(
        default=True,
        description="Score the resulting report against the ground-truth "
        "manifest and store the scoring with it.",
    )


class ScanJobOut(BaseModel):
    """A requested scan and its current state."""

    job_id: str
    target: str
    state: JobState
    evaluate: bool
    requested_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    duration_seconds: float | None = None
    scan_id: int | None = Field(
        default=None,
        description="The stored scan this job produced. Present once the job "
        "finishes, including when it failed — a failed scan is still a row.",
    )
    findings: int | None = None
    error: str | None = None
    scan_url: str | None = Field(
        default=None,
        description="Where to read the finished scan.",
    )

    @classmethod
    def of(cls, job: ScanJob) -> "ScanJobOut":
        duration = None
        if job.started_at is not None and job.finished_at is not None:
            duration = (job.finished_at - job.started_at).total_seconds()
        return cls(
            job_id=job.job_id,
            target=job.target,
            state=job.state,
            evaluate=job.evaluate,
            requested_at=job.requested_at,
            started_at=job.started_at,
            finished_at=job.finished_at,
            duration_seconds=duration,
            scan_id=job.scan_id,
            findings=job.findings,
            error=job.error,
            scan_url=f"/api/scans/{job.scan_id}" if job.scan_id else None,
        )


@router.post(
    "/scans",
    response_model=ScanJobOut,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Start a scan of the configured target",
)
def start_scan(request: ScanRequest, response: Response) -> ScanJobOut:
    """Queue a scan and return its job immediately.

    Returns 202 with the job, or 409 if this target is already being scanned.
    The conflict is not a rate limit: two scans of one target interleave their
    requests, and the differential comparison both engines depend on would be
    reasoning about a target changing underneath it.
    """
    settings = get_settings()
    config_path = settings.scanner_config_file

    if not config_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"scanner configuration not found at {config_path}",
        )

    # Read the target from the configuration rather than trusting the caller,
    # so the conflict check and the scan cannot disagree about what is being
    # scanned.
    from scanner.config import ConfigError, load_config

    try:
        config = load_config(config_path)
    except ConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"scanner configuration is invalid: {exc}",
        ) from exc

    try:
        job = get_registry().submit(
            target=config.target.base_url,
            config_path=config_path,
            evaluate=request.evaluate,
        )
    except JobConflict as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    response.headers["Location"] = f"/api/jobs/{job.job_id}"
    return ScanJobOut.of(job)


@router.get("/jobs", response_model=list[ScanJobOut], summary="Recent scan jobs")
def list_jobs() -> list[ScanJobOut]:
    """Recently requested scans, newest first.

    In-memory and therefore empty after a restart. The scans these jobs
    produced are in the database and are not affected.
    """
    return [ScanJobOut.of(job) for job in get_registry().list()]


@router.get("/jobs/{job_id}", response_model=ScanJobOut, summary="One scan job")
def get_job(job_id: str) -> ScanJobOut:
    """The current state of one requested scan."""
    job = get_registry().get(job_id)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=(
                f"no job {job_id!r}; jobs are held in memory and are forgotten "
                "when the server restarts"
            ),
        )
    return ScanJobOut.of(job)