"""Start-up check for the platform layer.

The scanner has ``check-config``, which validates scanner.toml before a scan
wastes requests on a misconfiguration. This is the same idea one layer down.

Two modes, because they answer two different questions:

* the default mode asks "can this machine reach its database and its files?"
* ``--schema`` asks "what schema does the code believe in?", which needs no
  database at all and is therefore the way to check a model change before
  writing the migration that applies it.

Run it as:  python -m server.check
            python -m server.check --schema
"""

from __future__ import annotations

import argparse
import sys

from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError

from server import __version__
from server.settings import REPO_ROOT, get_settings

EXIT_OK = 0
EXIT_SETTINGS_ERROR = 2
EXIT_DATABASE_UNREACHABLE = 3
EXIT_FILE_MISSING = 4


def describe_schema() -> int:
    """Print every table the ORM declares, without touching the database.

    Importing ``server.models`` is what registers the tables on the metadata;
    a model nobody imports is invisible here and would be equally invisible to
    Alembic. Printing the catalogue is therefore also a test that the import
    graph is intact.
    """
    from server import models  # noqa: F401  (import registers the tables)
    from server.db import Base

    tables = Base.metadata.sorted_tables
    print(f"server {__version__} - declared schema")
    print(f"  Tables : {len(tables)}")

    for table in tables:
        print(f"\n  {table.name}  ({len(table.columns)} columns)")
        for column in table.columns:
            flags: list[str] = []
            if column.primary_key:
                flags.append("pk")
            for foreign_key in sorted(
                column.foreign_keys, key=lambda item: item.target_fullname
            ):
                flags.append(f"-> {foreign_key.target_fullname}")
            if not column.nullable and not column.primary_key:
                flags.append("not null")
            if column.unique:
                flags.append("unique")
            suffix = f"   [{', '.join(flags)}]" if flags else ""
            print(f"      {column.name:<30} {str(column.type):<24}{suffix}")

        for constraint in sorted(table.constraints, key=lambda item: str(item.name)):
            name = getattr(constraint, "name", None)
            columns = getattr(constraint, "columns", None)
            if name and columns is not None and name.startswith("uq_"):
                joined = ", ".join(item.name for item in columns)
                print(f"      unique({joined})")

    return EXIT_OK


def check_environment() -> int:
    """Print the resolved settings, then test the database connection."""
    try:
        settings = get_settings()
    except Exception as exc:  # pydantic raises its own validation error type
        print(f"Settings error: {exc}", file=sys.stderr)
        return EXIT_SETTINGS_ERROR

    print(f"server {__version__} - platform configuration")
    print(f"  Repository root : {REPO_ROOT}")
    print(f"  Database URL    : {settings.redacted_database_url}")

    required = (
        ("Scanner config", settings.scanner_config_file),
        ("Ground truth", settings.ground_truth_file),
        ("Results dir", settings.results_directory),
    )
    missing = 0
    for label, path in required:
        if path.exists():
            print(f"  [ok]      {label:<15}: {path}")
        else:
            print(f"  [MISSING] {label:<15}: {path}")
            missing += 1

    print("\n  Database connection:")
    engine = create_engine(settings.database_url, future=True)
    try:
        with engine.connect() as connection:
            version = connection.execute(text("SELECT version()")).scalar_one()
            database = connection.execute(
                text("SELECT current_database()")
            ).scalar_one()
            tables = connection.execute(
                text(
                    "SELECT table_name FROM information_schema.tables "
                    "WHERE table_schema = 'public' ORDER BY table_name"
                )
            ).scalars().all()
    except SQLAlchemyError as exc:
        # The driver's message wraps the underlying socket error over several
        # lines; the first carries the part worth reading.
        reason = str(exc).strip().splitlines()[0]
        print(f"    UNREACHABLE - {reason}", file=sys.stderr)
        return EXIT_DATABASE_UNREACHABLE
    finally:
        engine.dispose()

    print(f"    connected to database '{database}'")
    print(f"    {version.split(' on ')[0]}")
    if tables:
        print(f"    tables present ({len(tables)}): {', '.join(tables)}")
    else:
        print("    tables present: none yet (run the migration in step 3.2b)")

    return EXIT_FILE_MISSING if missing else EXIT_OK


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="server.check",
        description="Verify the platform layer's settings, database, and schema.",
    )
    parser.add_argument(
        "--schema",
        action="store_true",
        help="Print the declared ORM schema and exit, without connecting.",
    )
    args = parser.parse_args()
    return describe_schema() if args.schema else check_environment()


if __name__ == "__main__":
    raise SystemExit(main())