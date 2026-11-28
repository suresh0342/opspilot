"""Database tables for the incident history and the audit log.

Three tables:

* ``incidents`` - one row per analysis run: a summary line, the number of
  issues per severity, the name of the analysed file and timestamps.
* ``issues`` - one row per issue found in a run, linked to its incident.
* ``audit_log`` - who (which role) did what, to what, and when. Rows are only
  ever added, never changed.

Raw log content is not stored. Every constraint and index has an explicit
name, so a database error names the rule that was broken and a migration tool
can refer to it later.

How to read the table classes: a column is NOT NULL unless its type says
``| None``.
"""

from collections.abc import Iterable
from datetime import UTC, datetime
from typing import get_args

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    PrimaryKeyConstraint,
    String,
    Text,
    UniqueConstraint,
    column,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from opspilot.audit import AUDIT_ACTORS, AuditAction
from opspilot.models import Category, Role, RunResult, Severity

# --------------------------------------------------------------------------
# Allowed values and column sizes
# --------------------------------------------------------------------------

# The values each "one of a fixed list" column accepts. They are read from the
# shared contracts (enums, tuples and the Literal type of RunResult.source_kind)
# so the database rules cannot drift away from the rest of the code.
SOURCE_KINDS: tuple[str, ...] = get_args(RunResult.model_fields["source_kind"].annotation)
ROLES: tuple[str, ...] = tuple(role.value for role in Role)
CATEGORIES: tuple[str, ...] = tuple(category.value for category in Category)
SEVERITIES: tuple[str, ...] = tuple(severity.value for severity in Severity)
AUDIT_ACTIONS: tuple[str, ...] = tuple(action.value for action in AuditAction)

# Sizes of the text columns that hold values from outside this package. The
# repository shortens text to these sizes before saving, because PostgreSQL
# rejects text that is longer than its column (SQLite does not check).
RUN_ID_LENGTH = 64
SOURCE_NAME_LENGTH = 255
ISSUE_KEY_LENGTH = 32
TITLE_LENGTH = 200
SERVICE_LENGTH = 200
JIRA_KEY_LENGTH = 32
TARGET_LENGTH = 255


def utc_now() -> datetime:
    """Return the current time as a timezone-aware UTC datetime."""
    return datetime.now(UTC)


# --------------------------------------------------------------------------
# CHECK constraint builders
#
# A CREATE TABLE statement cannot use bound parameters, so SQLAlchemy writes
# the values below into the statement text as quoted literals. That is safe
# here: every value is a constant from our own code (see the tuples above),
# never user input.
# --------------------------------------------------------------------------


def _one_of(column_name: str, allowed: Iterable[str], *, name: str) -> CheckConstraint:
    """Build a named CHECK constraint: the column must hold one of ``allowed``."""
    return CheckConstraint(column(column_name).in_(list(allowed)), name=name)


def _at_least(column_name: str, minimum: int, *, name: str) -> CheckConstraint:
    """Build a named CHECK constraint: the column's number must be ``minimum`` or more."""
    return CheckConstraint(column(column_name) >= minimum, name=name)


# --------------------------------------------------------------------------
# Tables
# --------------------------------------------------------------------------


class Base(DeclarativeBase):
    """Base class of every table class. ``Base.metadata`` knows all tables."""


class IncidentRow(Base):
    """One analysis run, as listed on the "Past incidents" page."""

    __tablename__ = "incidents"
    __table_args__ = (
        # Gives a name to the primary key that is marked on the ``id`` column.
        PrimaryKeyConstraint(name="pk_incidents"),
        UniqueConstraint("run_id", name="uq_incidents_run_id"),
        _one_of("source_kind", SOURCE_KINDS, name="ck_incidents_source_kind"),
        _one_of("actor_role", ROLES, name="ck_incidents_actor_role"),
        _at_least("lines_analysed", 0, name="ck_incidents_lines_analysed_non_negative"),
        _at_least("total_issues", 0, name="ck_incidents_total_issues_non_negative"),
        _at_least("critical_count", 0, name="ck_incidents_critical_count_non_negative"),
        _at_least("high_count", 0, name="ck_incidents_high_count_non_negative"),
        _at_least("medium_count", 0, name="ck_incidents_medium_count_non_negative"),
        _at_least("low_count", 0, name="ck_incidents_low_count_non_negative"),
        _at_least("duration_ms", 0, name="ck_incidents_duration_ms_non_negative"),
        # The counts are copies kept for fast listing; this keeps them consistent.
        CheckConstraint(
            column("total_issues")
            == column("critical_count")
            + column("high_count")
            + column("medium_count")
            + column("low_count"),
            name="ck_incidents_total_issues_is_sum",
        ),
        # The "Past incidents" page sorts by this column.
        Index("ix_incidents_started_at", "started_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[str] = mapped_column(String(RUN_ID_LENGTH))
    source_name: Mapped[str] = mapped_column(String(SOURCE_NAME_LENGTH))
    source_kind: Mapped[str] = mapped_column(String(16))
    actor_role: Mapped[str] = mapped_column(String(16))
    summary: Mapped[str] = mapped_column(Text)
    lines_analysed: Mapped[int] = mapped_column(Integer)
    total_issues: Mapped[int] = mapped_column(Integer)
    critical_count: Mapped[int] = mapped_column(Integer)
    high_count: Mapped[int] = mapped_column(Integer)
    medium_count: Mapped[int] = mapped_column(Integer)
    low_count: Mapped[int] = mapped_column(Integer)
    duration_ms: Mapped[int] = mapped_column(Integer)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    # The issues of this run. "all, delete-orphan" means: issues are saved
    # together with their incident and deleted together with it.
    issues: Mapped[list["IssueRow"]] = relationship(cascade="all, delete-orphan")


class IssueRow(Base):
    """One issue found in a run."""

    __tablename__ = "issues"
    __table_args__ = (
        PrimaryKeyConstraint(name="pk_issues"),
        # An issue ID such as ISSUE-1 appears only once per run.
        UniqueConstraint("incident_id", "issue_key", name="uq_issues_incident_id_issue_key"),
        _one_of("category", CATEGORIES, name="ck_issues_category"),
        _one_of("severity", SEVERITIES, name="ck_issues_severity"),
        _at_least("occurrences", 1, name="ck_issues_occurrences_positive"),
        Index("ix_issues_incident_id", "incident_id"),
        # The severity filter of the "Past incidents" page uses this index.
        Index("ix_issues_severity", "severity"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # ON DELETE CASCADE: the database itself removes the issues of a deleted incident.
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE", name="fk_issues_incident_id_incidents")
    )
    issue_key: Mapped[str] = mapped_column(String(ISSUE_KEY_LENGTH))
    title: Mapped[str] = mapped_column(String(TITLE_LENGTH))
    category: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(16))
    affected_service: Mapped[str] = mapped_column(String(SERVICE_LENGTH))
    occurrences: Mapped[int] = mapped_column(Integer)
    root_cause: Mapped[str | None] = mapped_column(Text)
    jira_key: Mapped[str | None] = mapped_column(String(JIRA_KEY_LENGTH))


class AuditLogRow(Base):
    """One security-relevant action: who did what, to what, and when."""

    __tablename__ = "audit_log"
    __table_args__ = (
        PrimaryKeyConstraint(name="pk_audit_log"),
        _one_of("actor_role", AUDIT_ACTORS, name="ck_audit_log_actor_role"),
        _one_of("action", AUDIT_ACTIONS, name="ck_audit_log_action"),
        Index("ix_audit_log_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    actor_role: Mapped[str] = mapped_column(String(16))
    action: Mapped[str] = mapped_column(String(32))
    target: Mapped[str] = mapped_column(String(TARGET_LENGTH))
