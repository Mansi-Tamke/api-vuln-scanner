"""Report endpoints: the scan as a document rather than as data.

Two formats, and the difference between them is the point.

**HTML is rendered** from the stored scan by ``server.reporting``. It is a
document for a person: self-contained, printable, and readable without this
platform running.

**JSON is served verbatim** -- the exact report Module 2 wrote, kept in
``scans.report_json`` since ingestion. It is deliberately not regenerated.
A reader who wants to check that the platform has not reinterpreted the
scanner's output can diff this against the file in ``results/``, and a
consumer that wants to process findings programmatically gets the schema
Module 2 defined rather than one invented here.

Neither can disclose a credential: the evidence they reference was redacted
by the scanner at capture time, before anything reached this system.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Response, status
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy.orm import selectinload

from server.db import session_scope
from server.models import Scan
from server.pdf import PdfUnavailable, render_pdf
from server.reporting import build_html

router = APIRouter(prefix="/api/scans", tags=["reports"])


def _attachment(filename: str) -> dict[str, str]:
    return {"Content-Disposition": f'attachment; filename="{filename}"'}


@router.get(
    "/{scan_id}/report.html",
    response_class=HTMLResponse,
    summary="This scan as a self-contained HTML document",
)
def html_report(
    scan_id: int,
    download: bool = Query(
        default=False,
        description="Send as a file attachment rather than rendering in the "
        "browser. Viewing is the common case, so inline is the default.",
    ),
) -> HTMLResponse:
    with session_scope() as session:
        scan = session.get(
            Scan,
            scan_id,
            options=[
                selectinload(Scan.findings),
                selectinload(Scan.evidence),
                selectinload(Scan.evaluations),
            ],
        )
        if scan is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"no scan with id {scan_id}",
            )

        # Observations are loaded lazily per finding. Touching them while the
        # session is open keeps the template free of database access, which it
        # would not survive once the session closes.
        for finding in scan.findings:
            _ = len(finding.observations)

        evaluation = scan.evaluations[0] if scan.evaluations else None
        document = build_html(scan, evaluation)

    return HTMLResponse(
        content=document,
        headers=_attachment(f"scan-{scan_id}-report.html") if download else None,
    )


@router.get(
    "/{scan_id}/report.json",
    summary="The scanner's original report for this scan, verbatim",
)
def json_report(scan_id: int, download: bool = Query(default=False)) -> JSONResponse:
    """Return the report exactly as Module 2 wrote it.

    Not rebuilt from the normalised tables. If the two ever disagreed, this
    is the one that is authoritative, because it is what the detector
    actually said.
    """
    with session_scope() as session:
        scan = session.get(Scan, scan_id)
        if scan is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"no scan with id {scan_id}",
            )
        if scan.report_json is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=(
                    f"scan {scan_id} has no stored report document; it failed "
                    "before producing one, or predates report retention"
                ),
            )
        document = scan.report_json

    return JSONResponse(
        content=document,
        headers=_attachment(f"scan-{scan_id}-report.json") if download else None,
    )

@router.get(
    "/{scan_id}/report.pdf",
    summary="This scan as a PDF",
    responses={
        503: {"description": "No PDF renderer installed on this deployment."}
    },
)
def pdf_report(scan_id: int) -> Response:
    """Render the HTML report to PDF.

    Declared with ``def`` rather than ``async def`` on purpose: FastAPI runs
    synchronous handlers in a worker thread, and the renderer cannot start
    inside a running event loop.
    """
    with session_scope() as session:
        scan = session.get(
            Scan,
            scan_id,
            options=[
                selectinload(Scan.findings),
                selectinload(Scan.evidence),
                selectinload(Scan.evaluations),
            ],
        )
        if scan is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"no scan with id {scan_id}",
            )
        for finding in scan.findings:
            _ = len(finding.observations)
        evaluation = scan.evaluations[0] if scan.evaluations else None
        document = build_html(scan, evaluation)

    try:
        payload = render_pdf(document)
    except PdfUnavailable as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    return Response(
        content=payload,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="scan-{scan_id}-report.pdf"'
        },
    )