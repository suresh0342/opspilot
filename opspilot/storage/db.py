"""Database connection set-up (the SQLAlchemy "engine").

Production uses PostgreSQL (Neon, a serverless Postgres) through the psycopg 3
driver. Tests and local experiments use SQLite.

The database is optional. ``get_engine`` returns ``None`` instead of raising
when no database is configured or the URL cannot be used. Creating an engine
never opens a connection: SQLAlchemy connects when the first query runs.

The database URL contains a password, so nothing in this module logs or prints
the URL, the engine or an exception message.
"""

import logging
import threading

from pydantic import SecretStr
from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine import URL, make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.pool import ConnectionPoolEntry, StaticPool

from opspilot.config import Settings
from opspilot.logging_setup import get_logger, log_event

# Seconds to wait for the database to accept a connection. Without a limit an
# unreachable database would make the app hang.
CONNECT_TIMEOUT_SECONDS = 10
# Serverless Postgres closes idle connections, so none is kept longer than this.
POOL_RECYCLE_SECONDS = 300
# Connections kept open, and how many more may be opened when all are busy.
POOL_SIZE = 2
POOL_MAX_OVERFLOW = 3

# The SQLAlchemy name for "PostgreSQL through the psycopg 3 driver".
POSTGRES_DRIVER = "postgresql+psycopg"
# Hosts on the same machine, where an unencrypted connection is acceptable.
_LOCAL_HOSTS = frozenset({None, "", "localhost", "127.0.0.1", "::1"})

logger = get_logger(__name__)

# SQLAlchemy's connection pool writes its own ERROR logs when cleaning up a
# broken connection. They include the full exception text and the connection
# (host, user and database name) and they do not pass through OpsPilot's
# redacting log formatter. OpsPilot reports storage failures itself, by
# exception type only, so the pool's messages are switched off.
logging.getLogger("sqlalchemy.pool").setLevel(logging.CRITICAL)

# One engine per database URL, shared by the whole app. The keys are SecretStr
# objects, so the URLs stay masked if this dict is ever printed.
_engines: dict[SecretStr, Engine] = {}
# Streamlit runs every browser session in its own thread. The lock stops two
# threads from creating two engines for the same URL at the same moment.
_engines_lock = threading.Lock()


def normalise_database_url(url: str) -> URL:
    """Parse a database URL and select the psycopg 3 driver for PostgreSQL.

    Hosting providers hand out URLs that start with ``postgresql://`` or
    ``postgres://``. Both become ``postgresql+psycopg://``. Everything else is
    kept as given: user, password, host, port, database name and the query
    parameters (for example ``sslmode`` and ``channel_binding``, which psycopg
    passes on to the PostgreSQL client library). URLs that already name a
    driver, and SQLite URLs, are returned unchanged.

    Args:
        url: the database URL as configured.

    Returns:
        The parsed URL. Its ``str()`` and ``repr()`` show the password as ``***``.

    Raises:
        sqlalchemy.exc.ArgumentError: if the text is not a database URL.
        ValueError: if the port is not a number.
    """
    parsed = make_url(url)
    if parsed.drivername in ("postgres", "postgresql"):
        return parsed.set(drivername=POSTGRES_DRIVER)
    return parsed


def _tls_options(url: URL) -> dict[str, str]:
    """Require an encrypted connection when the URL says nothing about TLS.

    Without ``sslmode`` the PostgreSQL client library tries TLS but quietly
    falls back to an unencrypted connection if the server does not offer it.
    Credentials and incident data must not travel in clear text, so
    ``sslmode=require`` is added. A database on the same machine is the one
    exception (local development). A URL that sets ``sslmode`` is respected.
    """
    if "sslmode" in url.query or url.host in _LOCAL_HOSTS:
        return {}
    return {"sslmode": "require"}


def create_db_engine(url: str) -> Engine:
    """Create a new engine for a PostgreSQL or SQLite URL, without connecting.

    Args:
        url: the database URL as configured.

    Returns:
        A new engine. Most code should call ``get_engine`` instead, which
        reuses one engine per URL.

    Raises:
        sqlalchemy.exc.ArgumentError: if the text is not a database URL.
        ValueError: if the URL is for a database other than PostgreSQL or
            SQLite, or its port is not a number.
        ImportError: if the database driver is not installed.
    """
    parsed = normalise_database_url(url)
    backend = parsed.get_backend_name()
    if backend == "sqlite":
        return _create_sqlite_engine(parsed)
    if backend != "postgresql":
        raise ValueError("only PostgreSQL and SQLite databases are supported")
    return create_engine(
        parsed,
        # Serverless Postgres closes idle connections. Test a pooled connection
        # before using it and quietly replace it if the server has closed it.
        pool_pre_ping=True,
        pool_recycle=POOL_RECYCLE_SECONDS,
        pool_size=POOL_SIZE,
        max_overflow=POOL_MAX_OVERFLOW,
        # Options for psycopg, in addition to everything the URL says.
        connect_args={
            **_tls_options(parsed),
            # The app's own limit wins over a connect_timeout in the URL.
            "connect_timeout": CONNECT_TIMEOUT_SECONDS,
            # Hosted Postgres is usually reached through a connection pooler
            # (Neon's pooled URL goes through PgBouncer). A pooler may give
            # every transaction a different server connection, and the
            # prepared statements psycopg would otherwise create on its own
            # belong to one server connection. This app's few small queries do
            # not need them, so they are switched off.
            "prepare_threshold": None,
        },
    )


def get_engine(settings: Settings) -> Engine | None:
    """Return the shared engine for the configured database, if there is one.

    The engine is created on the first call and reused afterwards, so the whole
    app shares one small connection pool per database URL.

    Args:
        settings: the application settings.

    Returns:
        The engine, or ``None`` when no database URL is configured or the URL
        cannot be turned into an engine. This function never raises.
    """
    secret_url = settings.database_url
    if secret_url is None:
        return None
    with _engines_lock:
        engine = _engines.get(secret_url)
        if engine is None:
            try:
                engine = create_db_engine(secret_url.get_secret_value())
            except Exception as error:
                # Every failure here means the same thing: no database. The
                # causes are unrelated (a URL that cannot be parsed, a missing
                # driver), so all exceptions are caught. Only the type is
                # logged because the message can quote parts of the URL.
                log_event(
                    logger,
                    "storage_error",
                    level=logging.WARNING,
                    operation="create_engine",
                    error_type=type(error).__name__,
                )
                return None
            _engines[secret_url] = engine
    return engine


def _create_sqlite_engine(url: URL) -> Engine:
    """Create a SQLite engine that enforces foreign keys on every connection."""
    if url.database in (None, "", ":memory:"):
        # An in-memory database lives inside one connection. StaticPool gives
        # that single connection to everyone who uses the engine, in any thread
        # (check_same_thread=False), so they all see the same tables and rows.
        engine = create_engine(url, poolclass=StaticPool, connect_args={"check_same_thread": False})
    else:
        engine = create_engine(url)
    event.listen(engine, "connect", _enable_sqlite_foreign_keys)
    return engine


def _enable_sqlite_foreign_keys(
    dbapi_connection: DBAPIConnection, _connection_record: ConnectionPoolEntry
) -> None:
    """Switch on foreign-key checks for a newly opened SQLite connection.

    SQLite ignores foreign keys unless each connection asks for them. Without
    this, an issue could point at an incident that does not exist and
    ``ON DELETE CASCADE`` would do nothing.
    """
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()
