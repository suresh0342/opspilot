"""Saving and reading the incident history and the audit log.

``Storage`` is the only way the rest of the app talks to the database. The
database is optional, so every public method follows the same rules:

* without an engine it returns ``False`` or ``None`` straight away,
* a database error is logged and turned into ``False`` or ``None``. It is
  never raised, so a database problem cannot break an analysis run.

Only the name of the failed operation and the exception type are logged.
Exception messages are left out because they can contain connection details
and stored data.

All statements are built with SQLAlchemy constructs. Values travel to the
database as bound parameters and are never pasted into the SQL text.
"""

import logging
import math
import time
from collections.abc import Callable
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy import ColumnElement, Engine, case, func, select
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from opspilot.audit import AUDIT_ACTORS, AuditAction
from opspilot.logging_setup import get_logger, log_event
from opspilot.models import SEVERITY_ORDER, Category, Role, RunResult, Severity
from opspilot.storage.schema import (
    AUDIT_ACTIONS,
    ISSUE_KEY_LENGTH,
    JIRA_KEY_LENGTH,
    RUN_ID_LENGTH,
    SERVICE_LENGTH,
    SOURCE_NAME_LENGTH,
    TARGET_LENGTH,
    TITLE_LENGTH,
    AuditLogRow,
    IncidentRow,
    IssueRow,
)

DEFAULT_PAGE_SIZE = 10
MAX_PAGE_SIZE = 50
# How long ``save_incident`` waits before its single retry.
RETRY_PAUSE_SECONDS = 1.0

logger = get_logger(__name__)

# What the read methods treat as "the database could not answer". Pydantic's
# ValidationError is included for a stored row that no longer fits the models
# below (for example a category that was removed from the code later on).
_READ_ERRORS = (SQLAlchemyError, ValidationError)

# Sort key that puts the most severe issues first: critical = 0, high = 1, ...
_SEVERITY_RANK = case(
    {severity.value: rank for rank, severity in enumerate(SEVERITY_ORDER)},
    value=IssueRow.severity,
)


# --------------------------------------------------------------------------
# What the read methods return
# --------------------------------------------------------------------------


class IncidentSummary(BaseModel):
    """One saved run, as listed on the "Past incidents" page."""

    # Lets Pydantic read the values straight from a database row object.
    model_config = ConfigDict(from_attributes=True)

    id: int
    run_id: str
    source_name: str
    source_kind: str = Field(description="'sample' or 'upload'")
    actor_role: Role
    summary: str
    lines_analysed: int
    total_issues: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    duration_ms: int
    started_at: datetime = Field(description="Always timezone-aware, in UTC")

    @field_validator("started_at")
    @classmethod
    def _started_at_in_utc(cls, value: datetime) -> datetime:
        """Make the timestamp timezone-aware (SQLite returns it without a zone)."""
        return _as_utc(value)


class IssueRecord(BaseModel):
    """One issue of a saved run."""

    model_config = ConfigDict(from_attributes=True)

    issue_key: str = Field(description="ID of the issue inside its run, for example ISSUE-1")
    title: str
    category: Category
    severity: Severity
    affected_service: str
    occurrences: int
    root_cause: str | None = None
    jira_key: str | None = Field(default=None, description="Set when a real ticket was created")


class IncidentPage(BaseModel):
    """One page of saved runs, plus the numbers needed to show page controls."""

    items: list[IncidentSummary]
    total: int = Field(ge=0, description="Incidents that match the filter, on all pages")
    page: int = Field(ge=1, description="Number of this page, starting at 1")
    page_size: int = Field(ge=1, le=MAX_PAGE_SIZE, description="Most incidents shown per page")

    @property
    def pages(self) -> int:
        """Number of pages for this filter. At least 1, so an empty list is "page 1 of 1"."""
        return max(1, math.ceil(self.total / self.page_size))


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def summarise_run(result: RunResult) -> str:
    """Describe a run in one line.

    Examples: "4 issues (2 critical, 1 high, 1 medium) from 248 log lines" and
    "No issues found in 120 log lines". A run that stopped with an error gets
    " (run did not finish)" added, so it cannot be mistaken for a clean log.
    """
    lines = _count_of(_lines_analysed(result), "log line")
    counts = result.severity_counts()
    # Only the severities that occur, most serious first: "2 critical, 1 high".
    found = [f"{counts[level]} {level.value}" for level in SEVERITY_ORDER if counts[level]]
    if found:
        summary = f"{_count_of(len(result.issues), 'issue')} ({', '.join(found)}) from {lines}"
    else:
        summary = f"No issues found in {lines}"
    if result.error is not None:
        summary += " (run did not finish)"
    return summary


def _count_of(count: int, noun: str) -> str:
    """Return a count with its noun: "1 issue", "3 issues"."""
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def _lines_analysed(result: RunResult) -> int:
    """Return how many log lines the run read (0 when the pre-processor did not run)."""
    return result.preprocess.total_lines if result.preprocess is not None else 0


def _as_utc(value: datetime) -> datetime:
    """Return ``value`` as a timezone-aware datetime in UTC.

    A datetime without a time zone is taken to be UTC already. That is what
    SQLite hands back: it stores the UTC times saved here without their zone.
    """
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _fit(value: str, max_length: int) -> str:
    """Make ``value`` acceptable for a text column of ``max_length`` characters.

    PostgreSQL rejects text that is longer than its column or that contains a
    NUL character (SQLite accepts both). A rejected value would lose the whole
    row. For the audit log that would let someone hide an entry by typing such
    a value, so the text is repaired here instead.
    """
    return value.replace("\x00", "")[:max_length]


def _build_incident_row(result: RunResult) -> IncidentRow:
    """Turn a run into an incident row with one issue row per issue."""
    counts = result.severity_counts()
    root_causes = {fix.issue_id: fix.root_cause_hypothesis for fix in result.remediations}
    # A dry-run ticket was never sent to JIRA, so it has no real key to store.
    jira_keys = {
        ticket.issue_id: _fit(ticket.key, JIRA_KEY_LENGTH)
        for ticket in result.jira_tickets
        if not ticket.dry_run and ticket.key is not None
    }
    return IncidentRow(
        run_id=_fit(result.run_id, RUN_ID_LENGTH),
        source_name=_fit(result.source_name, SOURCE_NAME_LENGTH),
        source_kind=result.source_kind,
        actor_role=result.role.value,
        summary=summarise_run(result),
        lines_analysed=_lines_analysed(result),
        total_issues=len(result.issues),
        critical_count=counts[Severity.CRITICAL],
        high_count=counts[Severity.HIGH],
        medium_count=counts[Severity.MEDIUM],
        low_count=counts[Severity.LOW],
        duration_ms=result.total_duration_ms(),
        started_at=_as_utc(result.started_at),
        finished_at=_as_utc(result.finished_at) if result.finished_at is not None else None,
        issues=[
            IssueRow(
                issue_key=_fit(issue.id, ISSUE_KEY_LENGTH),
                title=_fit(issue.title, TITLE_LENGTH),
                category=issue.category.value,
                severity=issue.severity.value,
                affected_service=_fit(issue.affected_service, SERVICE_LENGTH),
                occurrences=issue.occurrences,
                root_cause=root_causes.get(issue.id),
                jira_key=jira_keys.get(issue.id),
            )
            for issue in result.issues
        ],
    )


def _write_incident(engine: Engine, result: RunResult) -> None:
    """Store a run and its issues in one transaction, unless it is already stored."""
    incident = _build_incident_row(result)
    # ``session.begin()`` commits when the block ends and rolls everything back
    # when an error is raised inside it, so a half-saved incident cannot exist.
    with Session(engine) as session, session.begin():
        stored_id = session.scalar(
            select(IncidentRow.id).where(IncidentRow.run_id == incident.run_id)
        )
        if stored_id is None:
            # Adding the incident also adds its issues (see IncidentRow.issues).
            session.add(incident)


def _log_storage_error(operation: str, error: Exception, *, event: str = "storage_error") -> None:
    """Log which storage operation failed and the exception type, nothing more."""
    log_event(
        logger,
        event,
        level=logging.WARNING,
        operation=operation,
        error_type=type(error).__name__,
    )


# --------------------------------------------------------------------------
# The storage API used by the rest of the app
# --------------------------------------------------------------------------


class Storage:
    """Reads and writes the incident history and the audit log.

    Build it with the engine from ``get_engine``. With ``None`` instead of an
    engine the storage is switched off: every method returns ``False`` or
    ``None`` and the app carries on without history.
    """

    def __init__(
        self, engine: Engine | None, *, sleep: Callable[[float], None] = time.sleep
    ) -> None:
        """Create the storage.

        Args:
            engine: the database engine, or ``None`` when there is no database.
            sleep: the function that waits before ``save_incident`` retries.
                Tests pass a fake so that they do not really wait.
        """
        self._engine = engine
        self._sleep = sleep

    @property
    def available(self) -> bool:
        """True when a database is configured. Use ``ping`` to test that it answers."""
        return self._engine is not None

    def ping(self) -> bool:
        """Return True when the database answers a trivial query."""
        if self._engine is None:
            return False
        try:
            with self._engine.connect() as connection:
                connection.execute(select(1))
        except SQLAlchemyError as error:
            _log_storage_error("ping", error)
            return False
        return True

    def save_incident(self, result: RunResult) -> bool:
        """Store a run and its issues, all or nothing.

        Saving a run that is already stored (same ``run_id``) changes nothing
        and counts as success, so calling this twice is harmless.

        A serverless database can be asleep when the first statement arrives.
        That shows up as an ``OperationalError`` (a connection problem, not a
        data problem), so after one of those the save is tried once more after
        a short pause. The second try cannot store the run twice, because it
        also checks first whether the run is already there.

        Args:
            result: the finished run.

        Returns:
            True when the run is stored. False when storage is switched off or
            the database failed.
        """
        if self._engine is None:
            return False
        try:
            try:
                _write_incident(self._engine, result)
            except OperationalError as error:
                # Wait and try once more. If the second try fails as well, the
                # outer "except" below reports it.
                _log_storage_error("save_incident", error, event="storage_retry")
                self._sleep(RETRY_PAUSE_SECONDS)
                _write_incident(self._engine, result)
        except SQLAlchemyError as error:
            _log_storage_error("save_incident", error)
            return False
        return True

    def list_incidents(
        self,
        *,
        page: int = 1,
        page_size: int = DEFAULT_PAGE_SIZE,
        severity: Severity | None = None,
        newest_first: bool = True,
    ) -> IncidentPage | None:
        """Return one page of saved runs for the "Past incidents" page.

        Args:
            page: page number, starting at 1. Smaller values are treated as 1.
                A page after the last one is returned with no items.
            page_size: incidents per page, kept between 1 and ``MAX_PAGE_SIZE``.
            severity: when given, only runs with at least one issue of this
                severity are returned.
            newest_first: sort by start time, newest first (True) or oldest
                first (False).

        Returns:
            The page, or ``None`` when storage is switched off or the database
            failed.
        """
        if self._engine is None:
            return None
        page = max(page, 1)
        page_size = min(max(page_size, 1), MAX_PAGE_SIZE)

        filters: list[ColumnElement[bool]] = []
        if severity is not None:
            # EXISTS answers "does this incident have such an issue?" without
            # listing the incident once per matching issue, as a JOIN would.
            has_issue_with_severity = (
                select(IssueRow.id)
                .where(IssueRow.incident_id == IncidentRow.id)
                .where(IssueRow.severity == severity.value)
                .exists()
            )
            filters.append(has_issue_with_severity)
        # The id breaks ties, so runs with the same start time keep a fixed order.
        if newest_first:
            order = (IncidentRow.started_at.desc(), IncidentRow.id.desc())
        else:
            order = (IncidentRow.started_at.asc(), IncidentRow.id.asc())

        count_query = select(func.count()).select_from(IncidentRow).where(*filters)
        page_query = (
            select(IncidentRow)
            .where(*filters)
            .order_by(*order)
            .limit(page_size)
            .offset((page - 1) * page_size)
        )
        try:
            with Session(self._engine) as session:
                total = session.scalar(count_query) or 0
                rows = session.scalars(page_query).all()
                items = [IncidentSummary.model_validate(row) for row in rows]
        except _READ_ERRORS as error:
            _log_storage_error("list_incidents", error)
            return None
        return IncidentPage(items=items, total=total, page=page, page_size=page_size)

    def get_issues(self, incident_id: int) -> list[IssueRecord] | None:
        """Return the issues of one saved run, most severe first.

        Args:
            incident_id: the ``id`` of an ``IncidentSummary``.

        Returns:
            The issues (an empty list for an unknown incident), or ``None``
            when storage is switched off or the database failed.
        """
        if self._engine is None:
            return None
        query = (
            select(IssueRow)
            .where(IssueRow.incident_id == incident_id)
            .order_by(_SEVERITY_RANK, IssueRow.id)
        )
        try:
            with Session(self._engine) as session:
                rows = session.scalars(query).all()
                issues = [IssueRecord.model_validate(row) for row in rows]
        except _READ_ERRORS as error:
            _log_storage_error("get_issues", error)
            return None
        return issues

    def record_audit(self, actor_role: str, action: AuditAction, target: str) -> bool:
        """Add one entry to the audit log. Never raises.

        Args:
            actor_role: who acted, one of ``AUDIT_ACTORS``.
            action: what was done.
            target: what it was done to, for example an issue ID. Never a secret.

        Returns:
            True when the entry was stored. False when storage is switched off,
            the actor or action is not a known one, or the database failed.
        """
        if self._engine is None:
            return False
        if actor_role not in AUDIT_ACTORS or action not in AUDIT_ACTIONS:
            # The rejected values are not logged: unknown text has no place in a log.
            log_event(
                logger,
                "audit_entry_rejected",
                level=logging.WARNING,
                reason="unknown actor or action",
            )
            return False
        entry = AuditLogRow(
            actor_role=actor_role,
            # ``AuditAction(...)`` also accepts the plain text of an action.
            action=AuditAction(action).value,
            target=_fit(target, TARGET_LENGTH),
        )
        try:
            with Session(self._engine) as session, session.begin():
                session.add(entry)
        except SQLAlchemyError as error:
            _log_storage_error("record_audit", error)
            return False
        return True
