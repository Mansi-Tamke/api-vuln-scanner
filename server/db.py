"""Database engine, session factory, and the declarative base.

Everything that talks to PostgreSQL goes through this module, so there is one
engine per process and one place where connection behaviour is configured.

The engine is created lazily rather than at import time. A module that merely
*describes* the schema must be importable on a machine where the database
container is stopped: a schema dump, a test collection, or an Alembic
migration file all need the model definitions and none of them need a live
connection.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from server.settings import get_settings


class Base(DeclarativeBase):
    """The declarative base every ORM model inherits from.

    Its ``metadata`` attribute is the single catalogue of the schema. Alembic
    compares that catalogue against the live database to work out what has
    changed, which is why every model must be imported before the comparison
    runs — a model nobody imports is a table Alembic will never create.
    """


@lru_cache(maxsize=1)
def get_engine() -> Engine:
    """Return the process-wide engine, creating it on first use.

    ``pool_pre_ping`` sends a cheap round-trip before handing out a pooled
    connection. Without it, a connection the database closed while the
    scheduler sat idle between two scans is handed to the next request and
    fails there — an error that looks like a bug in the request rather than
    what it is, a stale socket.
    """
    settings = get_settings()
    return create_engine(settings.database_url, pool_pre_ping=True, future=True)


@lru_cache(maxsize=1)
def get_session_factory() -> sessionmaker[Session]:
    """Return the process-wide session factory.

    ``expire_on_commit=False`` keeps loaded objects readable after the
    transaction closes. Without it, reading ``scan.total_findings`` after a
    commit silently issues a fresh SELECT, which fails once the session is
    gone — a trap when a background scan hands its result to a response.
    """
    return sessionmaker(bind=get_engine(), expire_on_commit=False, future=True)


@contextmanager
def session_scope() -> Iterator[Session]:
    """Run a block of work inside one transaction.

    Commits if the block succeeds, rolls back if it raises, and always closes.
    A half-written scan is worse than no scan at all: a scan row whose
    findings failed to insert would be read by the dashboard as a clean
    result, which is a false negative introduced by the storage layer rather
    than by the detector.
    """
    session = get_session_factory()()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()