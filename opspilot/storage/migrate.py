"""Create the database schema.

Run it once before the first start, and again whenever you like::

    python -m opspilot.storage.migrate

It is safe to repeat: tables and indexes that already exist are left alone and
missing ones are created.

This is the simplest migration that works. SQLAlchemy creates whatever is
missing from the table classes in ``schema.py``, but it cannot change a table
that already exists (for example add a column). Once the schema starts to
change, the next step is a migration tool such as Alembic, which keeps every
change as a numbered script.
"""

import sys

from sqlalchemy import Engine, inspect
from sqlalchemy.exc import SQLAlchemyError

from opspilot.config import load_settings
from opspilot.logging_setup import configure_logging
from opspilot.storage.db import get_engine
from opspilot.storage.schema import Base


def run_migrations(engine: Engine) -> list[str]:
    """Create the tables and indexes that are missing.

    Args:
        engine: the database to prepare.

    Returns:
        The names of the OpsPilot tables that exist afterwards.

    Raises:
        sqlalchemy.exc.SQLAlchemyError: if the database cannot be reached or
            refuses a statement.
    """
    # One transaction for all statements: PostgreSQL then creates either the
    # complete schema or nothing.
    with engine.begin() as connection:
        Base.metadata.create_all(connection)
        # create_all skips a table that already exists, together with its
        # indexes. Checking each index on its own also adds an index that was
        # added to schema.py after the table was first created.
        for table in Base.metadata.sorted_tables:
            for index in table.indexes:
                index.create(connection, checkfirst=True)
        existing = set(inspect(connection).get_table_names())
    return [name for name in Base.metadata.tables if name in existing]


def main() -> int:
    """Run the migration from the command line.

    The messages never show the database URL or any part of it. When the
    database refuses, only the type of the error is shown, because the full
    error text can contain connection details.

    Returns:
        The exit code of the command: 0 when the schema is ready, 1 otherwise.
    """
    settings = load_settings()
    configure_logging(settings.secret_values())

    if settings.database_url is None:
        print(
            "No database to migrate: DATABASE_URL is not set, or its value is not a "
            "database URL.\n"
            "Add DATABASE_URL to your .env file (see .env.example) and run this "
            "command again.",
            file=sys.stderr,
        )
        return 1

    engine = get_engine(settings)
    if engine is None:
        print(
            "DATABASE_URL is set but could not be used to set up a database connection.\n"
            "It should look like postgresql://user:password@host/dbname",
            file=sys.stderr,
        )
        return 1

    try:
        tables = run_migrations(engine)
    except SQLAlchemyError as error:
        print(
            f"The migration failed ({type(error).__name__}).\n"
            "Check that DATABASE_URL is correct and that the database is running and "
            "reachable, then run this command again.",
            file=sys.stderr,
        )
        return 1
    finally:
        # Close the connection politely instead of leaving that to the exit.
        engine.dispose()

    print(f"The database is ready. Tables: {', '.join(tables)}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
