"""Rendering a report to PDF.

The HTML report already prints correctly from a browser, and for a person
that is enough. This exists for the cases where no person is driving: a
report attached to an alert, mailed on a schedule, or archived by a job.

**Chromium does the rendering, deliberately.** The alternative -- drawing the
PDF directly with a layout library -- would mean maintaining a second
description of the document, and the two would drift. The PDF is instead the
same HTML the browser shows, printed by the same engine, so a change to the
report template appears in both without being made twice.

**Absence is reported, not hidden.** Playwright is a heavy dependency and may
not be installed. The import is therefore attempted lazily and its absence
returns a clear explanation, so the endpoint answers "this deployment cannot
render PDFs, print from the browser instead" rather than a stack trace.
"""

from __future__ import annotations

import logging

logger = logging.getLogger("server.pdf")

#: Page setup. A4 with a margin wide enough for a binding edge, since these
#: are printed and submitted as often as they are read on screen.
PAGE_FORMAT = "A4"
MARGINS = {"top": "18mm", "bottom": "18mm", "left": "18mm", "right": "18mm"}


class PdfUnavailable(RuntimeError):
    """Raised when this deployment cannot render PDFs."""


def available() -> bool:
    """True if a rendering engine is installed."""
    try:
        import playwright.sync_api  # noqa: F401
    except ImportError:
        return False
    return True


def render_pdf(document: str) -> bytes:
    """Render an HTML document to PDF bytes.

    Must NOT be called from inside a running event loop: Playwright's
    synchronous API refuses to start under one. FastAPI runs handlers defined
    with ``def`` (rather than ``async def``) in a worker thread, which has no
    loop, so the report endpoint is declared synchronous on purpose.

    Args:
        document: A complete, self-contained HTML document.

    Returns:
        The PDF as bytes.

    Raises:
        PdfUnavailable: if no rendering engine is installed or it fails to start.
    """
    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise PdfUnavailable(
            "PDF rendering is not installed on this deployment. Install it with "
            "`pip install playwright` then `playwright install chromium`, or "
            "open the HTML report and print it to PDF from your browser."
        ) from exc

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page()
                # set_content rather than a URL: the document is already
                # self-contained, so there is nothing to fetch and no server
                # to point the browser at.
                page.set_content(document, wait_until="load")
                return page.pdf(
                    format=PAGE_FORMAT,
                    margin=MARGINS,
                    print_background=True,
                )
            finally:
                browser.close()
    except PlaywrightError as exc:
        logger.exception("PDF rendering failed")
        raise PdfUnavailable(
            f"the PDF renderer failed to start: {exc}. If Chromium was never "
            "downloaded, run `playwright install chromium`."
        ) from exc