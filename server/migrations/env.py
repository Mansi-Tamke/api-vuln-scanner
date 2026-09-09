"""Alembic environment for the platform layer.

Alembic needs two things to do its job: a description of the schema the code
believes in, and a connection to the schema the database actually has. It
compares the two and writes the difference out as a migration script.

This file supplies both, and deliberately does *not* take the connection URL
from alembic.ini. The placeholder line there is left untouched: a database
password belongs in .env, which is git-ignored, and never in a file that gets
committed. Reading the URL through the same settings object the rest of the
platform uses also means a migration can never be applied to a different
database than the one the application talks to.
"""

from __future__ import annotations

from logging.config import fileConfig

from alembic import context

# Importing server.models is what registers the six tables on Base.metadata.
# Without this import the metadata is empty, autogenerate sees a schema with
# no tables, and cheerfully writes a migration that DROPS everything.
from server import models  # noqa: F401
from server.db import Base, get_engine
from server.settings import get_settings

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

#: The catalogue autogenerate compares the live database against.
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """Emit SQL to stdout instead of running it.

    Useful for review: `alembic upgrade head --sql` shows exactly what would
    be executed, which is worth reading once before letting a tool alter a
    database that holds your measurements.
    """
    context.configure(
        url=get_settings().database_url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Connect to the database and run the migrations against it.

    ``compare_type`` and ``compare_server_default`` make autogenerate notice
    a column whose *type* changed, not merely one that was added or removed.
    Both are off by default, and a silently ignored type change is the classic
    way a migration history stops matching the database it claims to describe.
    """
    connectable = get_engine()

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            compare_server_default=True,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()