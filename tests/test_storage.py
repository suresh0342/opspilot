"""Tests for the optional database storage.

Everything runs against SQLite, in memory or in a temporary file. No test
opens a network connection: where PostgreSQL behaviour matters, the driver's
``connect`` function is replaced by a fake that refuses every connection.
"""

import json
import logging
import sqlite3
import threading
from datetime import UTC, datetime, timedelta, timezone

import psycopg
import pytest
from psycopg import conninfo
from sqlalchemy import Column, Integer, MetaData, Table, delete, event, func, inspect, select
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from opspilot.audit import AUDIT_ACTORS, AuditAction, AuditFn
from opspilot.models import Category, JiraTicket, Role, Severity
from opspilot.storage import db, migrate, schema
from opspilot.storage.db import (
    CONNECT_TIMEOUT_SECONDS,
    create_db_engine,
    get_engine,
    normalise_database_url,
)
from opspilot.storage.migrate import run_migrations
from opspilot.storage.repository import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    RETRY_PAUSE_SECONDS,
    IncidentPage,
    Storage,
    summarise_run,
)
from opspilot.storage.schema import AuditLogRow, Base, IncidentRow, IssueRow
from tests.factories import make_issue, make_preprocess, make_run_result, make_settings

# A made-up URL with the same shape as the one a Postgres host hands out.
POSTGRES_URL = "postgresql://app_user:fake-password@db.example.test/appdb?sslmode=require&channel_binding=require"
# Parts of that URL. None of them may ever show up in a log or on the screen.
CONNECTION_DETAILS = ("fake-password", "app_user", "db.example.test", "appdb")
# The kind of text a database driver puts into its error messages.
DRIVER_MESSAGE = 'connection to "db.example.test" failed: bad password for user "app_user"'

# When the run built by make_run_result started.
STARTED_AT = datetime(2026, 11, 20, 3, 0, 0, tzinfo=UTC)
TABLES = ["incidents", "issues", "audit_log"]


# --------------------------------------------------------------------------
# Fixtures and helpers
# --------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _empty_engine_cache(monkeypatch):
    """Every test starts with an empty engine cache."""
    monkeypatch.setattr(db, "_engines", {})


@pytest.fixture
def engine():
    """A fresh in-memory SQLite database with the schema in place."""
    engine = create_db_engine("sqlite://")
    run_migrations(engine)
    yield engine
    engine.dispose()


@pytest.fixture
def file_engine(tmp_path):
    """A SQLite database in a file, with the schema in place and no open connection."""
    engine = create_db_engine(f"sqlite:///{tmp_path}/history.db")
    run_migrations(engine)
    engine.dispose()  # the next query has to open a new connection
    yield engine
    engine.dispose()


@pytest.fixture
def pauses():
    """The pauses the storage asked for before a retry. Nothing really sleeps."""
    return []


@pytest.fixture
def storage(engine, pauses):
    return Storage(engine, sleep=pauses.append)


class _LogCollector(logging.Handler):
    """Keeps every log record as a dict: the event name plus its fields."""

    def __init__(self):
        super().__init__()
        self.entries = []

    def emit(self, record):
        entry = {"event": record.getMessage(), **getattr(record, "fields", {})}
        if record.exc_info:
            entry["traceback"] = True  # storage logs must never carry one
        self.entries.append(entry)


@pytest.fixture
def logs():
    """Everything the storage package logs during a test."""
    collector = _LogCollector()
    # Attached to the package's own logger, so it works no matter how other
    # tests have configured the application's root logger.
    logger = logging.getLogger("opspilot.storage")
    previous_level = logger.level
    logger.addHandler(collector)
    logger.setLevel(logging.DEBUG)
    yield collector.entries
    logger.removeHandler(collector)
    logger.setLevel(previous_level)


@pytest.fixture
def postgres_calls(monkeypatch):
    """Replace psycopg's ``connect`` so that no network connection is made.

    The fake records the settings it was called with and then fails the way an
    unreachable server does. Returns the list of recorded calls.
    """
    calls = []

    def refuse(*args, **kwargs):
        # "context" is SQLAlchemy's type adapter, not a connection setting.
        calls.append({key: value for key, value in kwargs.items() if key != "context"})
        raise psycopg.OperationalError(DRIVER_MESSAGE)

    monkeypatch.setattr(psycopg, "connect", refuse)
    return calls


@pytest.fixture
def sql_texts(engine):
    """The text of every SQL statement sent to the database during a test."""
    texts = []

    @event.listens_for(engine, "before_cursor_execute")
    def record(connection, cursor, statement, parameters, context, executemany):
        texts.append(statement)

    return texts


def _refuse_connections(engine, times):
    """Make the next ``times`` connection attempts fail."""

    @event.listens_for(engine, "do_connect")
    def refuse(dialect, connection_record, args, kwargs):
        nonlocal times
        if times > 0:
            times -= 1
            raise sqlite3.OperationalError(DRIVER_MESSAGE)


def _fail_first_issue_insert(engine):
    """Break the connection (once) at the moment the first issue is written."""
    failed = False

    @event.listens_for(engine, "do_execute")
    def fail_once(cursor, statement, parameters, context):
        nonlocal failed
        if statement.startswith("INSERT INTO issues") and not failed:
            failed = True
            raise sqlite3.OperationalError("database is locked")


def _run(number, **overrides):
    """A run with its own ID that started ``number`` hours after the first one."""
    values = {"run_id": f"run-{number}", "started_at": STARTED_AT + timedelta(hours=number)}
    return make_run_result(**{**values, **overrides})


def _issues(*severities):
    """One issue per severity, numbered ISSUE-1, ISSUE-2, ..."""
    return [
        make_issue(id=f"ISSUE-{number}", severity=severity)
        for number, severity in enumerate(severities, start=1)
    ]


def _run_ids(page):
    return [incident.run_id for incident in page.items]


def _count(engine, row_class):
    with Session(engine) as session:
        return session.scalar(select(func.count()).select_from(row_class))


def _incident_row(**overrides):
    """A valid incident row built by hand, to test the database rules directly."""
    values = {
        "run_id": "run-by-hand",
        "source_name": "example.log",
        "source_kind": "upload",
        "actor_role": "guest",
        "summary": "No issues found in 3 log lines",
        "lines_analysed": 3,
        "total_issues": 0,
        "critical_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "duration_ms": 5,
        "started_at": STARTED_AT,
    }
    return IncidentRow(**{**values, **overrides})


def _issue_row(**overrides):
    values = {
        "issue_key": "ISSUE-1",
        "title": "Disk is full",
        "category": "storage",
        "severity": "high",
        "affected_service": "db-1",
        "occurrences": 3,
    }
    return IssueRow(**{**values, **overrides})


def _incident_row_with_issues(*issues):
    """A valid incident row whose counts match the given (high severity) issues."""
    return _incident_row(total_issues=len(issues), high_count=len(issues), issues=list(issues))


def _insert(engine, *rows):
    with Session(engine) as session, session.begin():
        session.add_all(rows)


def _assert_no_connection_details(text):
    for detail in CONNECTION_DETAILS:
        assert detail not in text


def _assert_every_operation_fails_quietly(storage):
    """Reads return None and writes return False. Nothing is raised."""
    assert storage.save_incident(make_run_result()) is False
    assert storage.list_incidents() is None
    assert storage.get_issues(1) is None
    assert storage.record_audit("guest", AuditAction.SLACK_POST, "run-test-1") is False


# --------------------------------------------------------------------------
# Database URLs
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "postgres://app_user:fake-password@db.example.test/appdb",
        "postgresql://app_user:fake-password@db.example.test/appdb",
        "postgresql+psycopg://app_user:fake-password@db.example.test/appdb",
    ],
)
def test_postgres_urls_select_the_psycopg_3_driver(url):
    assert normalise_database_url(url).drivername == "postgresql+psycopg"


@pytest.mark.parametrize("url", ["sqlite://", "sqlite:///:memory:", "sqlite:///history.db"])
def test_sqlite_urls_are_not_changed(url):
    assert normalise_database_url(url) == make_url(url)


def test_normalising_keeps_every_other_part_of_the_url():
    url = normalise_database_url(
        "postgres://app_user:p%40ss%3Aword@db.example.test:6543/appdb"
        "?sslmode=require&channel_binding=require"
    )

    assert url.username == "app_user"
    assert url.password == "p@ss:word"  # %40 and %3A are the escaped forms of @ and :
    assert url.host == "db.example.test"
    assert url.port == 6543
    assert url.database == "appdb"
    assert dict(url.query) == {"sslmode": "require", "channel_binding": "require"}


def test_password_is_hidden_when_a_url_or_engine_is_shown():
    url = normalise_database_url(POSTGRES_URL)

    assert url.password == "fake-password"  # still available to the driver
    for shown in (str(url), repr(url), repr(create_db_engine(POSTGRES_URL))):
        assert "fake-password" not in shown
        assert "***" in shown


# --------------------------------------------------------------------------
# Engines
# --------------------------------------------------------------------------


def test_postgres_engine_options(monkeypatch):
    options = {}
    real_create_engine = db.create_engine

    def spy(url, **kwargs):
        options.update(kwargs)
        return real_create_engine(url, **kwargs)

    monkeypatch.setattr(db, "create_engine", spy)
    engine = create_db_engine(POSTGRES_URL)

    assert engine.dialect.driver == "psycopg"
    assert options == {
        "pool_pre_ping": True,
        "pool_recycle": 300,
        "pool_size": 2,
        "max_overflow": 3,
        "connect_args": {"connect_timeout": 10, "prepare_threshold": None},
    }


def test_psycopg_receives_the_url_as_given_plus_the_apps_options(postgres_calls):
    engine = create_db_engine(POSTGRES_URL)
    with pytest.raises(OperationalError):
        engine.connect()

    (settings,) = postgres_calls
    # An option of psycopg itself: do not create prepared statements.
    assert settings.pop("prepare_threshold") is None
    assert settings == {
        "host": "db.example.test",
        "user": "app_user",
        "password": "fake-password",
        "dbname": "appdb",
        "sslmode": "require",
        "channel_binding": "require",
        "connect_timeout": CONNECT_TIMEOUT_SECONDS,
    }
    # The rest goes to libpq, the PostgreSQL client library inside psycopg,
    # and libpq knows every one of these settings. This call only parses
    # them, it does not connect.
    conninfo.make_conninfo(**settings)


def test_the_apps_connect_timeout_wins_over_one_in_the_url(postgres_calls):
    engine = create_db_engine(POSTGRES_URL + "&connect_timeout=600")
    with pytest.raises(OperationalError):
        engine.connect()

    assert postgres_calls[0]["connect_timeout"] == CONNECT_TIMEOUT_SECONDS


def test_other_databases_are_refused():
    with pytest.raises(ValueError, match="only PostgreSQL and SQLite"):
        create_db_engine("mysql://app_user:fake-password@db.example.test/appdb")


@pytest.mark.parametrize("url", ["sqlite://", "sqlite:///:memory:"])
def test_in_memory_sqlite_uses_one_shared_connection(url):
    assert isinstance(create_db_engine(url).pool, StaticPool)


def test_in_memory_sqlite_is_shared_between_threads(storage):
    storage.save_incident(make_run_result())
    seen_by_thread = []

    thread = threading.Thread(target=lambda: seen_by_thread.append(storage.list_incidents()))
    thread.start()
    thread.join()

    assert seen_by_thread[0].total == 1


def test_sqlite_checks_foreign_keys_on_every_connection(engine, file_engine):
    for sqlite_engine in (engine, file_engine):
        with sqlite_engine.connect() as connection:
            assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1


def test_sqlalchemy_pool_does_not_write_its_own_error_logs():
    # Those logs would contain the host, user and database name.
    pool_logger = logging.getLogger("sqlalchemy.pool.impl.QueuePool")
    assert not pool_logger.isEnabledFor(logging.ERROR)


def test_get_engine_returns_none_without_a_database_url():
    assert get_engine(make_settings(DATABASE_URL=None)) is None


def test_get_engine_reuses_one_engine_per_url(tmp_path):
    first = get_engine(make_settings())

    # Two separate settings objects with the same URL share one engine.
    assert get_engine(make_settings()) is first
    other = get_engine(make_settings(DATABASE_URL=f"sqlite:///{tmp_path}/other.db"))
    assert other is not None
    assert other is not first


def test_get_engine_returns_none_for_an_unusable_url(logs):
    # The port must be a number, so this URL cannot be parsed.
    settings = make_settings(
        DATABASE_URL="postgresql://app_user:fake-password@db.example.test:not-a-port/appdb"
    )

    assert get_engine(settings) is None
    assert logs == [
        {"event": "storage_error", "operation": "create_engine", "error_type": "ValueError"}
    ]


def test_get_engine_does_not_connect(postgres_calls):
    assert get_engine(make_settings(DATABASE_URL=POSTGRES_URL)) is not None
    assert postgres_calls == []


# --------------------------------------------------------------------------
# Schema and migration
# --------------------------------------------------------------------------


def test_migration_creates_the_tables_and_can_be_repeated():
    engine = create_db_engine("sqlite://")

    assert run_migrations(engine) == TABLES
    assert run_migrations(engine) == TABLES
    assert sorted(inspect(engine).get_table_names()) == sorted(TABLES)


def test_repeating_the_migration_keeps_the_data(storage, engine):
    storage.save_incident(make_run_result())
    run_migrations(engine)

    assert storage.list_incidents().total == 1


def test_migration_reports_only_its_own_tables(engine):
    # A table of some other application in the same database.
    Table("other_app_notes", MetaData(), Column("id", Integer, primary_key=True)).create(engine)

    assert run_migrations(engine) == TABLES
    assert "other_app_notes" in inspect(engine).get_table_names()  # left alone


def test_migration_creates_the_named_indexes(engine):
    inspector = inspect(engine)
    index_names = {
        table: sorted(index["name"] for index in inspector.get_indexes(table)) for table in TABLES
    }

    assert index_names == {
        "incidents": ["ix_incidents_started_at"],
        "issues": ["ix_issues_incident_id", "ix_issues_severity"],
        "audit_log": ["ix_audit_log_created_at"],
    }


def test_migration_adds_an_index_that_is_missing_from_an_existing_table(engine):
    (severity_index,) = (i for i in IssueRow.__table__.indexes if i.name == "ix_issues_severity")
    severity_index.drop(engine)

    run_migrations(engine)

    index_names = [index["name"] for index in inspect(engine).get_indexes("issues")]
    assert "ix_issues_severity" in index_names


def test_every_constraint_and_index_has_an_explicit_name():
    for table in Base.metadata.tables.values():
        for rule in [*table.constraints, *table.indexes]:
            assert isinstance(rule.name, str), f"unnamed {type(rule).__name__} on {table.name}"
            # Every name starts with the kind of rule: pk, fk, uq, ck or ix.
            assert rule.name.split("_")[0] in {"pk", "fk", "uq", "ck", "ix"}


def test_constraint_names_reach_the_database(engine):
    inspector = inspect(engine)
    (foreign_key,) = inspector.get_foreign_keys("issues")
    check_names = {check["name"] for check in inspector.get_check_constraints("issues")}

    assert [inspector.get_pk_constraint(table)["name"] for table in TABLES] == [
        "pk_incidents",
        "pk_issues",
        "pk_audit_log",
    ]
    assert inspector.get_unique_constraints("incidents")[0]["name"] == "uq_incidents_run_id"
    assert foreign_key["name"] == "fk_issues_incident_id_incidents"
    assert foreign_key["options"] == {"ondelete": "CASCADE"}
    assert check_names == {
        "ck_issues_category",
        "ck_issues_severity",
        "ck_issues_occurrences_positive",
    }


def test_allowed_values_are_read_from_the_shared_contracts():
    assert schema.SOURCE_KINDS == ("sample", "upload")
    assert schema.ROLES == ("guest", "operator")
    assert schema.SEVERITIES == ("critical", "high", "medium", "low")
    assert set(schema.CATEGORIES) == {category.value for category in Category}
    assert set(schema.AUDIT_ACTIONS) == {action.value for action in AuditAction}


@pytest.mark.parametrize(
    ("allowed_values", "column"),
    [
        (schema.SOURCE_KINDS, IncidentRow.source_kind),
        (schema.ROLES, IncidentRow.actor_role),
        (schema.CATEGORIES, IssueRow.category),
        (schema.SEVERITIES, IssueRow.severity),
        (AUDIT_ACTORS, AuditLogRow.actor_role),
        (schema.AUDIT_ACTIONS, AuditLogRow.action),
    ],
)
def test_allowed_values_fit_into_their_columns(allowed_values, column):
    assert max(len(value) for value in allowed_values) <= column.type.length


# --------------------------------------------------------------------------
# The database enforces its rules
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("overrides", "broken_rule"),
    [
        ({"source_kind": "email"}, "ck_incidents_source_kind"),
        ({"actor_role": "admin"}, "ck_incidents_actor_role"),
        ({"lines_analysed": -1}, "ck_incidents_lines_analysed_non_negative"),
        ({"duration_ms": -1}, "ck_incidents_duration_ms_non_negative"),
        ({"critical_count": -1, "high_count": 1}, "ck_incidents_critical_count_non_negative"),
        ({"total_issues": 2, "low_count": 1}, "ck_incidents_total_issues_is_sum"),
    ],
)
def test_database_rejects_an_invalid_incident(engine, overrides, broken_rule):
    # SQLite names the broken rule in its error message.
    with pytest.raises(IntegrityError, match=broken_rule):
        _insert(engine, _incident_row(**overrides))


@pytest.mark.parametrize(
    ("overrides", "broken_rule"),
    [
        ({"severity": "catastrophic"}, "ck_issues_severity"),
        ({"category": "weather"}, "ck_issues_category"),
        ({"occurrences": 0}, "ck_issues_occurrences_positive"),
    ],
)
def test_database_rejects_an_invalid_issue(engine, overrides, broken_rule):
    incident = _incident_row_with_issues(_issue_row(**overrides))

    with pytest.raises(IntegrityError, match=broken_rule):
        _insert(engine, incident)
    assert _count(engine, IncidentRow) == 0  # the incident was rolled back as well


@pytest.mark.parametrize(
    ("overrides", "broken_rule"),
    [
        ({"actor_role": "root"}, "ck_audit_log_actor_role"),
        ({"action": "drop_tables"}, "ck_audit_log_action"),
        ({"target": None}, "NOT NULL constraint failed"),
    ],
)
def test_database_rejects_an_invalid_audit_entry(engine, overrides, broken_rule):
    values = {"actor_role": "operator", "action": "slack_post", "target": "run-test-1"}

    with pytest.raises(IntegrityError, match=broken_rule):
        _insert(engine, AuditLogRow(**{**values, **overrides}))


def test_database_rejects_a_second_incident_with_the_same_run_id(engine):
    _insert(engine, _incident_row())

    with pytest.raises(IntegrityError, match="UNIQUE constraint failed"):
        _insert(engine, _incident_row())


def test_database_rejects_the_same_issue_key_twice_in_one_incident(engine):
    incident = _incident_row_with_issues(_issue_row(), _issue_row())

    with pytest.raises(IntegrityError, match="UNIQUE constraint failed"):
        _insert(engine, incident)


def test_database_rejects_an_issue_without_an_incident(engine):
    with pytest.raises(IntegrityError, match="FOREIGN KEY constraint failed"):
        _insert(engine, _issue_row(incident_id=12345))


def test_deleting_an_incident_in_the_database_deletes_its_issues(engine):
    _insert(engine, _incident_row_with_issues(_issue_row()))

    # A plain DELETE statement: the database's ON DELETE CASCADE does the rest.
    with engine.begin() as connection:
        connection.execute(delete(IncidentRow).where(IncidentRow.run_id == "run-by-hand"))

    assert _count(engine, IssueRow) == 0


def test_deleting_an_incident_object_deletes_its_issues(engine):
    _insert(engine, _incident_row_with_issues(_issue_row()))

    with Session(engine) as session, session.begin():
        session.delete(session.scalars(select(IncidentRow)).one())

    assert _count(engine, IncidentRow) == 0
    assert _count(engine, IssueRow) == 0


# --------------------------------------------------------------------------
# Saving and reading incidents
# --------------------------------------------------------------------------


def test_healthy_storage_is_available_and_answers(storage):
    assert storage.available is True
    assert storage.ping() is True


def test_saved_run_appears_in_the_list(storage):
    assert storage.save_incident(make_run_result()) is True

    page = storage.list_incidents()
    (incident,) = page.items
    assert page.total == 1
    assert incident.model_dump(exclude={"id"}) == {
        "run_id": "run-test-1",
        "source_name": "example.log",
        "source_kind": "upload",
        "actor_role": Role.GUEST,
        "summary": "1 issue (1 critical) from 120 log lines",
        "lines_analysed": 120,
        "total_issues": 1,
        "critical_count": 1,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "duration_ms": 2412,  # 12 ms pre-processor + 2400 ms classifier
        "started_at": STARTED_AT,
    }


def test_issues_of_a_saved_run_can_be_read(storage):
    storage.save_incident(make_run_result())
    (incident,) = storage.list_incidents().items

    (issue,) = storage.get_issues(incident.id)
    assert issue.model_dump() == {
        "issue_key": "ISSUE-1",
        "title": "Database connection pool exhausted",
        "category": Category.RESOURCE_EXHAUSTION,
        "severity": Severity.CRITICAL,
        "affected_service": "orders-api",
        "occurrences": 14,
        "root_cause": "A slow query holds connections longer than the pool timeout.",
        "jira_key": None,  # the ticket of this run was a dry run
    }


def test_only_real_jira_tickets_are_stored(storage):
    run = make_run_result(
        issues=_issues(Severity.CRITICAL, Severity.CRITICAL),
        jira_tickets=[
            JiraTicket(issue_id="ISSUE-1", dry_run=False, key="OPS-12", payload={}),
            JiraTicket(issue_id="ISSUE-2", dry_run=True, payload={}),
        ],
    )
    storage.save_incident(run)

    issues = storage.get_issues(storage.list_incidents().items[0].id)
    assert {issue.issue_key: issue.jira_key for issue in issues} == {
        "ISSUE-1": "OPS-12",
        "ISSUE-2": None,
    }


def test_issue_without_a_remediation_has_no_root_cause(storage):
    storage.save_incident(make_run_result(remediations=[]))

    (issue,) = storage.get_issues(storage.list_incidents().items[0].id)
    assert issue.root_cause is None


def test_severity_counts_are_stored(storage):
    severities = (Severity.CRITICAL, Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)
    storage.save_incident(make_run_result(issues=_issues(*severities)))

    (incident,) = storage.list_incidents().items
    assert incident.total_issues == 4
    assert incident.critical_count == 2
    assert incident.high_count == 1
    assert incident.medium_count == 1
    assert incident.low_count == 0


def test_run_without_issues_preprocessor_or_trace_can_be_saved(storage):
    run = make_run_result(issues=[], remediations=[], preprocess=None, trace=[])
    assert storage.save_incident(run) is True

    (incident,) = storage.list_incidents().items
    assert incident.total_issues == 0
    assert incident.lines_analysed == 0
    assert incident.duration_ms == 0
    assert storage.get_issues(incident.id) == []


def test_every_category_and_severity_can_be_stored(storage):
    severities = list(Severity)
    issues = [
        make_issue(
            id=f"ISSUE-{number}",
            category=category,
            severity=severities[number % len(severities)],
        )
        for number, category in enumerate(Category)
    ]
    assert storage.save_incident(make_run_result(issues=issues)) is True

    stored = storage.get_issues(storage.list_incidents().items[0].id)
    assert {issue.category for issue in stored} == set(Category)
    assert {issue.severity for issue in stored} == set(Severity)


def test_start_time_comes_back_timezone_aware_in_utc(storage):
    india = timezone(timedelta(hours=5, minutes=30))
    storage.save_incident(make_run_result(started_at=datetime(2026, 11, 20, 8, 30, tzinfo=india)))

    (incident,) = storage.list_incidents().items
    assert incident.started_at == STARTED_AT  # 08:30 in India is 03:00 UTC
    assert incident.started_at.utcoffset() == timedelta(0)


def test_start_time_without_a_time_zone_is_taken_as_utc(storage):
    storage.save_incident(make_run_result(started_at=STARTED_AT.replace(tzinfo=None)))

    assert storage.list_incidents().items[0].started_at == STARTED_AT


def test_timestamps_are_filled_in(storage, engine):
    storage.save_incident(make_run_result())

    with Session(engine) as session:
        row = session.scalars(select(IncidentRow)).one()
    assert row.finished_at is not None
    assert row.created_at is not None  # set by Python when the row is created
    assert schema.utc_now().utcoffset() == timedelta(0)


def test_saving_the_same_run_twice_keeps_one_copy(storage, engine):
    run = make_run_result()

    assert storage.save_incident(run) is True
    assert storage.save_incident(run) is True
    assert _count(engine, IncidentRow) == 1
    assert _count(engine, IssueRow) == 1


def test_run_is_saved_completely_or_not_at_all(storage, engine, pauses, logs):
    # Two issues with the same ID break a rule of the issues table.
    run = make_run_result(issues=[make_issue(), make_issue()])

    assert storage.save_incident(run) is False
    assert _count(engine, IncidentRow) == 0
    assert _count(engine, IssueRow) == 0
    assert pauses == []  # a data problem is not retried
    assert logs == [
        {"event": "storage_error", "operation": "save_incident", "error_type": "IntegrityError"}
    ]


def test_text_is_made_to_fit_its_column(storage, engine):
    run = make_run_result(run_id="r" * 100, source_name="bad\x00name-" + "n" * 300)
    assert storage.save_incident(run) is True

    with Session(engine) as session:
        row = session.scalars(select(IncidentRow)).one()
    assert row.run_id == "r" * 64
    assert row.source_name == "badname-" + "n" * 247  # NUL removed, cut to 255 characters


def test_values_are_sent_as_parameters_and_never_as_part_of_the_sql(storage, engine, sql_texts):
    hostile = "x'); DROP TABLE incidents; --"
    issue = make_issue(title=hostile, affected_service=hostile)
    run = make_run_result(run_id=hostile, source_name=hostile, issues=[issue])

    assert storage.save_incident(run) is True
    assert storage.record_audit("guest", AuditAction.SLACK_POST, hostile) is True
    (incident,) = storage.list_incidents(severity=Severity.CRITICAL).items
    (stored_issue,) = storage.get_issues(incident.id)

    # The text is stored and returned as it is: to the database it is only data.
    assert (incident.run_id, incident.source_name) == (hostile, hostile)
    assert (stored_issue.title, stored_issue.affected_service) == (hostile, hostile)
    with Session(engine) as session:
        assert session.scalars(select(AuditLogRow.target)).one() == hostile
    # No statement contains a quoted value at all, only "?" placeholders.
    assert len(sql_texts) >= 5
    assert not [text for text in sql_texts if "'" in text or "DROP" in text]


# --------------------------------------------------------------------------
# Pagination, sorting and the severity filter
# --------------------------------------------------------------------------


def test_history_is_split_into_pages(storage):
    for number in range(12):
        storage.save_incident(_run(number))

    pages = [storage.list_incidents(page=number, page_size=5) for number in (1, 2, 3)]
    assert [(page.total, page.pages, page.page, page.page_size) for page in pages] == [
        (12, 3, 1, 5),
        (12, 3, 2, 5),
        (12, 3, 3, 5),
    ]
    assert [len(page.items) for page in pages] == [5, 5, 2]
    # Together the pages hold every run exactly once, newest first.
    assert [run_id for page in pages for run_id in _run_ids(page)] == [
        f"run-{number}" for number in range(11, -1, -1)
    ]


def test_page_after_the_last_one_is_empty(storage):
    storage.save_incident(make_run_result())

    page = storage.list_incidents(page=2)
    assert page.items == []
    assert (page.total, page.page, page.pages) == (1, 2, 1)


def test_default_page_size(storage):
    assert storage.list_incidents().page_size == DEFAULT_PAGE_SIZE == 10


@pytest.mark.parametrize(
    ("asked_page", "asked_size", "used_page", "used_size"),
    [
        (0, 5, 1, 5),
        (-3, 5, 1, 5),
        (2, 0, 2, 1),
        (2, -5, 2, 1),
        (1, MAX_PAGE_SIZE + 1, 1, MAX_PAGE_SIZE),
    ],
)
def test_page_and_page_size_are_kept_in_range(
    storage, asked_page, asked_size, used_page, used_size
):
    page = storage.list_incidents(page=asked_page, page_size=asked_size)

    assert (page.page, page.page_size) == (used_page, used_size)


@pytest.mark.parametrize(
    ("total", "page_size", "pages"),
    [(0, 10, 1), (1, 10, 1), (10, 10, 1), (11, 10, 2), (50, 7, 8)],
)
def test_number_of_pages(total, page_size, pages):
    assert IncidentPage(items=[], total=total, page=1, page_size=page_size).pages == pages


def test_empty_history_is_one_empty_page(storage):
    page = storage.list_incidents()

    assert (page.items, page.total, page.pages) == ([], 0, 1)


def test_incidents_are_sorted_by_start_time(storage):
    for number in (2, 0, 1):
        storage.save_incident(_run(number))

    assert _run_ids(storage.list_incidents()) == ["run-2", "run-1", "run-0"]
    assert _run_ids(storage.list_incidents(newest_first=False)) == ["run-0", "run-1", "run-2"]


def test_runs_with_the_same_start_time_keep_a_fixed_order(storage):
    for run_id in ("first", "second", "third"):
        storage.save_incident(make_run_result(run_id=run_id))

    assert _run_ids(storage.list_incidents()) == ["third", "second", "first"]
    assert _run_ids(storage.list_incidents(newest_first=False)) == ["first", "second", "third"]


def test_sorting_always_ends_with_the_id(storage, sql_texts):
    # SQLite happens to return equal start times in id order even without
    # being asked. PostgreSQL makes no such promise, so the statement itself
    # is checked: without the id, pages could overlap there.
    storage.list_incidents()
    storage.list_incidents(newest_first=False)

    newest_first, oldest_first = (text for text in sql_texts if "ORDER BY" in text)
    assert "ORDER BY incidents.started_at DESC, incidents.id DESC" in newest_first
    assert "ORDER BY incidents.started_at ASC, incidents.id ASC" in oldest_first


def test_severity_filter(storage):
    storage.save_incident(_run(1, issues=_issues(Severity.CRITICAL, Severity.CRITICAL)))
    storage.save_incident(_run(2, issues=_issues(Severity.HIGH, Severity.LOW)))
    storage.save_incident(_run(3, issues=[]))

    def matching(severity):
        page = storage.list_incidents(severity=severity)
        return page.total, _run_ids(page)

    # Listed once, although two of its issues are critical.
    assert matching(Severity.CRITICAL) == (1, ["run-1"])
    assert matching(Severity.HIGH) == (1, ["run-2"])
    assert matching(Severity.LOW) == (1, ["run-2"])
    assert matching(Severity.MEDIUM) == (0, [])
    assert matching(None) == (3, ["run-3", "run-2", "run-1"])


def test_severity_filter_works_together_with_pages_and_sorting(storage):
    for number in range(6):
        severity = Severity.CRITICAL if number % 2 == 0 else Severity.LOW
        storage.save_incident(_run(number, issues=_issues(severity)))

    page = storage.list_incidents(
        severity=Severity.CRITICAL, page=2, page_size=2, newest_first=False
    )
    assert (page.total, page.pages) == (3, 2)
    assert _run_ids(page) == ["run-4"]  # run-0 and run-2 are on page 1


def test_issues_are_listed_most_severe_first(storage):
    severities = (
        Severity.LOW,
        Severity.CRITICAL,
        Severity.MEDIUM,
        Severity.HIGH,
        Severity.CRITICAL,
    )
    storage.save_incident(make_run_result(issues=_issues(*severities)))

    issues = storage.get_issues(storage.list_incidents().items[0].id)
    assert [(issue.severity, issue.issue_key) for issue in issues] == [
        (Severity.CRITICAL, "ISSUE-2"),
        (Severity.CRITICAL, "ISSUE-5"),
        (Severity.HIGH, "ISSUE-4"),
        (Severity.MEDIUM, "ISSUE-3"),
        (Severity.LOW, "ISSUE-1"),
    ]


def test_unknown_incident_has_no_issues(storage):
    assert storage.get_issues(12345) == []


# --------------------------------------------------------------------------
# Audit log
# --------------------------------------------------------------------------


def test_audit_entry_is_stored(storage, engine):
    assert storage.record_audit("operator", AuditAction.TICKET_APPROVED, "ISSUE-1") is True

    with Session(engine) as session:
        entry = session.scalars(select(AuditLogRow)).one()
    assert (entry.actor_role, entry.action, entry.target) == (
        "operator",
        "ticket_approved",
        "ISSUE-1",
    )
    assert entry.created_at is not None


def test_every_known_actor_and_action_is_accepted(storage, engine):
    for actor in AUDIT_ACTORS:
        for action in AuditAction:
            assert storage.record_audit(actor, action, "run-test-1") is True

    assert _count(engine, AuditLogRow) == len(AUDIT_ACTORS) * len(AuditAction)


@pytest.mark.parametrize(
    ("actor", "action"),
    [
        ("root", AuditAction.SLACK_POST),
        ("", AuditAction.SLACK_POST),
        ("operator", "drop_tables"),
        ("operator", None),
    ],
)
def test_unknown_actor_or_action_is_refused_without_raising(storage, engine, logs, actor, action):
    assert storage.record_audit(actor, action, "run-test-1") is False

    assert _count(engine, AuditLogRow) == 0
    assert logs == [{"event": "audit_entry_rejected", "reason": "unknown actor or action"}]


def test_record_audit_works_as_the_apps_audit_function(storage, engine):
    audit: AuditFn = storage.record_audit

    # Callers may pass a Role (which is also text) and the action as plain text.
    audit(Role.OPERATOR, "slack_post", "run-test-1")

    with Session(engine) as session:
        entry = session.scalars(select(AuditLogRow)).one()
    assert (entry.actor_role, entry.action) == ("operator", "slack_post")


def test_audit_entry_is_stored_by_the_retry_when_the_database_was_asleep(
    file_engine, pauses, logs, monkeypatch
):
    storage = Storage(file_engine, sleep=pauses.append)
    real_begin = Session.begin
    calls = []

    def asleep_once(self):
        calls.append("begin")
        if len(calls) == 1:
            raise OperationalError("INSERT", {}, Exception("the database is waking up"))
        return real_begin(self)

    monkeypatch.setattr(Session, "begin", asleep_once)

    assert storage.record_audit(Role.OPERATOR.value, AuditAction.TICKET_APPROVED, "run-1/ISSUE-1")
    assert pauses == [RETRY_PAUSE_SECONDS]
    assert [(entry["event"], entry["operation"]) for entry in logs] == [
        ("storage_retry", "record_audit")
    ]
    monkeypatch.undo()
    with Session(file_engine) as session:
        targets = list(session.scalars(select(AuditLogRow.target)))
    assert targets == ["run-1/ISSUE-1"]  # stored exactly once


def test_audit_target_cannot_make_the_entry_fail(storage, engine):
    # A sign-in name typed by a stranger: far too long and with a NUL character.
    typed_name = "bad\x00name-" + "x" * 300

    assert storage.record_audit("anonymous", AuditAction.SIGN_IN_FAILURE, typed_name) is True
    with Session(engine) as session:
        entry = session.scalars(select(AuditLogRow)).one()
    assert entry.target == "badname-" + "x" * 247


# --------------------------------------------------------------------------
# Storage is optional: missing, broken and slow databases
# --------------------------------------------------------------------------


def test_storage_without_an_engine_is_switched_off(logs):
    storage = Storage(None)

    assert storage.available is False
    assert storage.ping() is False
    _assert_every_operation_fails_quietly(storage)
    assert logs == []  # being switched off is not an error


def test_database_without_tables_fails_quietly(pauses, logs):
    storage = Storage(create_db_engine("sqlite://"), sleep=pauses.append)  # never migrated

    assert storage.available is True
    assert storage.ping() is True  # the database answers, only the tables are missing
    _assert_every_operation_fails_quietly(storage)
    assert [(entry["event"], entry["operation"]) for entry in logs] == [
        ("storage_retry", "save_incident"),
        ("storage_error", "save_incident"),
        ("storage_error", "list_incidents"),
        ("storage_error", "get_issues"),
        ("storage_retry", "record_audit"),
        ("storage_error", "record_audit"),
    ]


def test_database_file_that_cannot_be_opened_fails_quietly(tmp_path, pauses):
    engine = create_db_engine(f"sqlite:///{tmp_path}/no-such-folder/history.db")
    storage = Storage(engine, sleep=pauses.append)

    assert storage.ping() is False
    _assert_every_operation_fails_quietly(storage)


def test_unreachable_postgres_fails_quietly_and_keeps_secrets_out_of_the_logs(
    postgres_calls, pauses, logs
):
    storage = Storage(create_db_engine(POSTGRES_URL), sleep=pauses.append)

    assert storage.ping() is False
    _assert_every_operation_fails_quietly(storage)

    # The two writes (save_incident and record_audit) retry once each. Reads do not.
    assert pauses == [RETRY_PAUSE_SECONDS] * 2
    assert len(postgres_calls) == 7  # ping, save (twice), list, issues, audit (twice)
    # Each log entry holds the operation and the exception type, nothing else.
    assert [sorted(entry) for entry in logs] == [["error_type", "event", "operation"]] * 7
    assert {entry["error_type"] for entry in logs} == {"OperationalError"}
    _assert_no_connection_details(json.dumps(logs))


def test_stored_row_that_the_code_no_longer_understands_fails_quietly(storage, engine, logs):
    storage.save_incident(make_run_result())
    (incident,) = storage.list_incidents().items
    # Simulate a category that was removed from the code after the row was
    # stored. SQLite can be told to skip its CHECK rules for this.
    with engine.begin() as connection:
        connection.exec_driver_sql("PRAGMA ignore_check_constraints=ON")
        connection.execute(IssueRow.__table__.update().values(category="retired_category"))
        connection.exec_driver_sql("PRAGMA ignore_check_constraints=OFF")

    assert storage.get_issues(incident.id) is None
    assert logs == [
        {"event": "storage_error", "operation": "get_issues", "error_type": "ValidationError"}
    ]


def test_save_is_retried_once_after_a_connection_error(file_engine, pauses, logs):
    _refuse_connections(file_engine, times=1)
    storage = Storage(file_engine, sleep=pauses.append)

    assert storage.save_incident(make_run_result()) is True
    assert pauses == [RETRY_PAUSE_SECONDS]
    assert storage.list_incidents().total == 1
    assert logs == [
        {"event": "storage_retry", "operation": "save_incident", "error_type": "OperationalError"}
    ]


def test_save_gives_up_after_the_second_connection_error(file_engine, pauses):
    _refuse_connections(file_engine, times=2)
    storage = Storage(file_engine, sleep=pauses.append)

    assert storage.save_incident(make_run_result()) is False
    assert pauses == [RETRY_PAUSE_SECONDS]
    assert storage.list_incidents().total == 0  # the third connection works again


def test_retry_after_a_failure_in_the_middle_of_a_save_stores_one_copy(engine, storage, pauses):
    _fail_first_issue_insert(engine)

    assert storage.save_incident(make_run_result()) is True
    assert pauses == [RETRY_PAUSE_SECONDS]
    # The half-written first attempt was rolled back before the second one.
    assert _count(engine, IncidentRow) == 1
    assert _count(engine, IssueRow) == 1


# --------------------------------------------------------------------------
# The one-line summary
# --------------------------------------------------------------------------


def test_summary_of_a_run_with_issues():
    severities = (Severity.MEDIUM, Severity.CRITICAL, Severity.HIGH, Severity.CRITICAL)
    run = make_run_result(issues=_issues(*severities), preprocess=make_preprocess(total_lines=248))

    assert summarise_run(run) == "4 issues (2 critical, 1 high, 1 medium) from 248 log lines"


def test_summary_of_a_run_without_issues():
    assert summarise_run(make_run_result(issues=[])) == "No issues found in 120 log lines"


def test_summary_uses_singular_words_for_one():
    run = make_run_result(preprocess=make_preprocess(total_lines=1, parsed_lines=1))

    assert summarise_run(run) == "1 issue (1 critical) from 1 log line"


def test_summary_when_the_preprocessor_did_not_run():
    run = make_run_result(issues=[], preprocess=None)

    assert summarise_run(run) == "No issues found in 0 log lines"


def test_summary_of_a_run_that_stopped_with_an_error():
    run = make_run_result(issues=[], error="The classifier did not answer.")

    assert summarise_run(run) == "No issues found in 120 log lines (run did not finish)"


# --------------------------------------------------------------------------
# The migration command
# --------------------------------------------------------------------------


@pytest.fixture
def run_main(monkeypatch, capsys):
    """Run ``migrate.main`` with fake settings. The real ``.env`` is never read.

    Returns a function that gives back the exit code, what was printed, what
    was printed as an error and the secrets that logging was told to mask.
    """

    def run(settings):
        masked_secrets = []
        monkeypatch.setattr(migrate, "load_settings", lambda: settings)
        # main() sets up logging for the command line. Recording the call
        # instead keeps the logging of the test session as it is.
        monkeypatch.setattr(migrate, "configure_logging", masked_secrets.extend)
        exit_code = migrate.main()
        printed = capsys.readouterr()
        return exit_code, printed.out, printed.err, masked_secrets

    return run


def test_main_creates_the_schema(run_main, tmp_path):
    url = f"sqlite:///{tmp_path}/history.db"

    exit_code, output, errors, masked_secrets = run_main(make_settings(DATABASE_URL=url))

    assert exit_code == 0
    assert "incidents, issues, audit_log" in output
    assert errors == ""
    assert "history.db" not in output  # no part of the URL is shown
    assert url in masked_secrets
    assert sorted(inspect(create_db_engine(url)).get_table_names()) == sorted(TABLES)


def test_main_without_a_database_url(run_main):
    exit_code, output, errors, _ = run_main(make_settings(DATABASE_URL=None))

    assert exit_code == 1
    assert output == ""
    assert "DATABASE_URL is not set" in errors


def test_main_with_an_unusable_database_url(run_main):
    settings = make_settings(
        DATABASE_URL="postgresql://app_user:fake-password@db.example.test:not-a-port/appdb"
    )

    exit_code, output, errors, _ = run_main(settings)

    assert exit_code == 1
    assert output == ""
    assert "DATABASE_URL is set but could not be used" in errors
    _assert_no_connection_details(errors)


def test_main_when_the_database_cannot_be_reached(run_main, postgres_calls):
    exit_code, output, errors, _ = run_main(make_settings(DATABASE_URL=POSTGRES_URL))

    assert exit_code == 1
    assert output == ""
    assert "OperationalError" in errors  # the type of the error, not its text
    assert len(postgres_calls) == 1
    _assert_no_connection_details(errors)


# --- TLS for remote PostgreSQL ---------------------------------------------------------


def test_remote_postgres_without_sslmode_gets_tls_required():
    url = db.normalise_database_url("postgresql://app:pw@db.example.test/prod")
    assert db._tls_options(url) == {"sslmode": "require"}


def test_sslmode_from_the_url_is_respected():
    for mode in ("require", "verify-full", "disable"):
        url = db.normalise_database_url(f"postgresql://app:pw@db.example.test/prod?sslmode={mode}")
        assert db._tls_options(url) == {}
        assert url.query["sslmode"] == mode


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "[::1]"])
def test_local_postgres_may_be_unencrypted(host):
    url = db.normalise_database_url(f"postgresql://app:pw@{host}/dev")
    assert db._tls_options(url) == {}
