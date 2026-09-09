"""Shared dependencies for the HTTP API.

FastAPI's dependency injection is how a request gets the things it needs
without every handler building them itself. Declaring ``session: Session =
Depends(get_session)`` on a handler means FastAPI opens a database session
before the handler runs and closes it afterwards, whether the handler
returned or raised.
"""

from __future__ import annotations

from collections.abc import Iterator

from sqlalchemy.orm import Session

from server.db import get_session_factory


def get_session() -> Iterator[Session]:
    """Yield a database session for the lifetime of one request.

    Read-only by design: this dependency does not commit. Every endpoint in
    Phase B answers questions, and a request that only reads should not be
    able to write by forgetting to. The endpoints that do change data (the
    scan trigger in step 3.7) use ``session_scope`` explicitly, so a write is
    always visible in the code that performs it.

    The session is closed in ``finally``, so a handler that raises still
    returns its connection to the pool rather than leaking it.
    """
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()