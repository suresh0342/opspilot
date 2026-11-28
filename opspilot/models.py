"""Shared data contracts for OpsPilot.

Every piece of data that moves between the pre-processor, the agents, the
integrations, the database and the UI is described here as a Pydantic model.
Pydantic validates data when a model is created, so a bad value (for example a
made-up severity returned by the LLM) is rejected at the boundary instead of
spreading through the app.

Models whose docstring says "LLM output" are sent to the model as a JSON schema
(structured output). They deliberately use only simple types, because strict
JSON-schema mode supports a limited set of schema features. Extra rules (text
length, value ranges) are enforced by validators after the model answers.
"""

import unicodedata
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator

# --------------------------------------------------------------------------
# Enumerations
# --------------------------------------------------------------------------


class Severity(StrEnum):
    """How serious an issue is."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# Most serious first. Used for sorting and for showing counts in a fixed order.
SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
)


class Category(StrEnum):
    """The kind of problem an issue describes."""

    CONNECTIVITY = "connectivity"
    AUTHENTICATION = "authentication"
    CERTIFICATE = "certificate"
    DATA_INTEGRITY = "data_integrity"
    RESOURCE_EXHAUSTION = "resource_exhaustion"
    AVAILABILITY = "availability"
    PERFORMANCE = "performance"
    STORAGE = "storage"
    CONFIGURATION = "configuration"
    SECURITY = "security"
    OTHER = "other"


class Role(StrEnum):
    """Who is using the app. The role decides what external actions are allowed."""

    GUEST = "guest"
    OPERATOR = "operator"


class AgentStatus(StrEnum):
    """Where a pipeline step is in its life cycle (shown in the live trace)."""

    WAITING = "waiting"
    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    DONE = "done"
    SKIPPED = "skipped"
    FAILED = "failed"


# --------------------------------------------------------------------------
# Text cleaning used by the validators below
# --------------------------------------------------------------------------

# Unicode categories of characters that cannot be seen. "Cc" are control
# characters. "Cf" are formatting characters such as zero-width spaces,
# text-direction marks and language tags. They have no place in titles or log
# lines and can be used to hide text or to change the order it is shown in.
_HIDDEN_CATEGORIES = ("Cc", "Cf")


def clean_text(value: str, max_length: int) -> str:
    """Return ``value`` as tidy single-line text.

    Removes characters that cannot be seen, collapses runs of whitespace
    (including line breaks) into single spaces and shortens the text to
    ``max_length``.

    Raises:
        ValueError: if nothing is left after cleaning.
    """
    # Whitespace is kept at first (tabs and line breaks are control characters
    # too); the line after this one turns every run of it into a single space.
    visible = "".join(
        char
        for char in value
        if char.isspace() or unicodedata.category(char) not in _HIDDEN_CATEGORIES
    )
    text = " ".join(visible.split())
    if not text:
        raise ValueError("text must not be empty")
    if len(text) > max_length:
        text = text[: max_length - 1].rstrip() + "…"
    return text


def _cleaner(max_length: int) -> AfterValidator:
    """Build a Pydantic validator that applies ``clean_text`` with a fixed limit."""
    return AfterValidator(lambda value: clean_text(value, max_length))


# Reusable text types. They look like plain strings in the JSON schema sent to
# the LLM; the cleaning only runs when Pydantic validates a value.
ShortText = Annotated[str, _cleaner(160)]
MediumText = Annotated[str, _cleaner(500)]
LongText = Annotated[str, _cleaner(1500)]
LogLineText = Annotated[str, _cleaner(500)]
# Values copied out of a log line by the pre-processor.
ServiceText = Annotated[str, _cleaner(80)]
TimestampText = Annotated[str, _cleaner(40)]


# --------------------------------------------------------------------------
# Step 0: pre-processor output
# --------------------------------------------------------------------------


class ErrorGroup(BaseModel):
    """Repeated log lines that share the same normalised message (signature)."""

    group_id: str = Field(description="Stable ID such as G1, used by the LLM to cite evidence")
    signature: ShortText = Field(description="Message with numbers, IDs and addresses replaced")
    level: str = Field(description="Log level in upper case, for example ERROR or WARN")
    service: ServiceText = Field(description="Service or component that wrote the lines")
    count: int = Field(ge=1, description="How many lines belong to this group")
    first_seen: TimestampText | None = Field(default=None, description="Time of the first line")
    last_seen: TimestampText | None = Field(default=None, description="Time of the last line")
    sample_lines: list[LogLineText] = Field(description="A few raw lines, used as evidence")


class PreprocessResult(BaseModel):
    """What the pre-processor learned from a log file (no LLM involved)."""

    total_lines: int = Field(ge=0, description="Lines read from the file")
    parsed_lines: int = Field(ge=0, description="Lines that matched a known log format")
    level_counts: dict[str, int] = Field(description="Number of lines per log level")
    groups: list[ErrorGroup] = Field(description="Error and warning groups sent to the LLM")
    total_groups: int = Field(ge=0, description="Groups found before the size cap was applied")
    truncated: bool = Field(description="True when lines or groups were dropped to stay small")
    notes: list[str] = Field(default_factory=list, description="Friendly notes for the user")
    masked_counts: dict[str, int] = Field(
        default_factory=dict,
        description="Sensitive values replaced by placeholders before anything else, per kind",
    )


# --------------------------------------------------------------------------
# Step 1: Log Classifier Agent
# --------------------------------------------------------------------------


class IssueDraft(BaseModel):
    """LLM output: one problem found in the grouped errors."""

    model_config = ConfigDict(extra="forbid")

    title: ShortText = Field(description="Short, specific title of the problem")
    category: Category = Field(description="The category that fits best")
    severity: Severity = Field(description="critical, high, medium or low")
    affected_service: ShortText = Field(description="Service or component that is affected")
    summary: LongText = Field(description="One or two sentences on what is going wrong")
    group_ids: list[str] = Field(
        description="IDs of the error groups (for example G1) that are evidence for this issue"
    )

    @field_validator("group_ids")
    @classmethod
    def _needs_evidence(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("every issue must cite at least one error group")
        return value


class ClassifierOutput(BaseModel):
    """LLM output: every issue the classifier found."""

    model_config = ConfigDict(extra="forbid")

    issues: list[IssueDraft]


class Issue(IssueDraft):
    """A classified issue plus facts added by code (never by the LLM).

    The evidence lines and counts are copied from the pre-processor's groups,
    so they are always real lines from the log and cannot be invented.
    """

    id: str = Field(description="Stable ID such as ISSUE-1")
    evidence_lines: list[LogLineText] = Field(description="Raw log lines that show the problem")
    occurrences: int = Field(ge=1, description="Total number of matching log lines")
    first_seen: TimestampText | None = None
    last_seen: TimestampText | None = None


# --------------------------------------------------------------------------
# Step 2: Remediation Agent
# --------------------------------------------------------------------------


class Remediation(BaseModel):
    """LLM output: how to fix one issue."""

    model_config = ConfigDict(extra="forbid")

    issue_id: str = Field(description="ID of the issue this fix is for, for example ISSUE-1")
    root_cause_hypothesis: LongText = Field(description="Most likely root cause")
    fix_steps: list[MediumText] = Field(description="Concrete steps to fix the issue, in order")
    rationale: LongText = Field(description="Why these steps address the root cause")
    confidence: float = Field(description="Confidence in the root cause, from 0.0 to 1.0")

    @field_validator("fix_steps")
    @classmethod
    def _needs_steps(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("at least one fix step is required")
        return value

    @field_validator("confidence")
    @classmethod
    def _confidence_range(cls, value: float) -> float:
        if not 0.0 <= value <= 1.0:
            raise ValueError("confidence must be between 0.0 and 1.0")
        return value


class RemediationOutput(BaseModel):
    """LLM output: one remediation per issue."""

    model_config = ConfigDict(extra="forbid")

    remediations: list[Remediation]


# --------------------------------------------------------------------------
# Step 3: Cookbook Agent
# --------------------------------------------------------------------------


class RunbookSection(BaseModel):
    """LLM output: one part of the runbook, with its checklist steps."""

    model_config = ConfigDict(extra="forbid")

    heading: ShortText = Field(description="Section heading, for example 'Stabilise the service'")
    steps: list[MediumText] = Field(description="Checklist steps, each one action")

    @field_validator("steps")
    @classmethod
    def _needs_steps(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("a runbook section needs at least one step")
        return value


class RunbookOutput(BaseModel):
    """LLM output: the runbook as structured data (code turns it into markdown)."""

    model_config = ConfigDict(extra="forbid")

    title: ShortText = Field(description="Title of the runbook")
    overview: LongText = Field(description="Two or three sentences describing the incident")
    sections: list[RunbookSection] = Field(description="Ordered sections of the checklist")

    @field_validator("sections")
    @classmethod
    def _needs_sections(cls, value: list[RunbookSection]) -> list[RunbookSection]:
        if not value:
            raise ValueError("a runbook needs at least one section")
        return value


class Runbook(BaseModel):
    """The finished runbook: a markdown checklist ready to show or download."""

    title: str
    markdown: str


# --------------------------------------------------------------------------
# Steps 4 to 6: approval, JIRA and Slack
# --------------------------------------------------------------------------


class ApprovalDecision(BaseModel):
    """The human decision on which critical issues may become JIRA tickets."""

    approved_issue_ids: list[str] = Field(default_factory=list)
    rejected_issue_ids: list[str] = Field(default_factory=list)


class JiraTicket(BaseModel):
    """The outcome of trying to create one JIRA ticket."""

    issue_id: str
    dry_run: bool = Field(description="True when nothing was sent to JIRA")
    key: str | None = Field(default=None, description="Ticket key such as OPS-12 (real runs only)")
    url: str | None = Field(default=None, description="Browser link to the ticket")
    payload: dict[str, Any] = Field(description="Exact JSON body sent (or that would be sent)")
    note: str = Field(default="", description="Friendly explanation, for example why dry run")


class SlackResult(BaseModel):
    """The outcome of trying to post the summary to Slack."""

    dry_run: bool = Field(description="True when nothing was sent to Slack")
    channel: str | None = Field(default=None, description="Channel name, for display only")
    payload: dict[str, Any] = Field(description="Exact JSON body sent (or that would be sent)")
    note: str = Field(default="", description="Friendly explanation, for example why dry run")


# --------------------------------------------------------------------------
# Trace and final result
# --------------------------------------------------------------------------


class AgentTrace(BaseModel):
    """One row of the live agent trace."""

    agent: str = Field(description="Step key, for example 'classifier'")
    status: AgentStatus
    input_summary: str = ""
    output_summary: str = ""
    duration_ms: int = Field(default=0, ge=0)


class RunResult(BaseModel):
    """Everything produced by one analysis run.

    This is what the UI shows, what "Replay saved run" loads from disk and what
    the database stores a summary of.
    """

    run_id: str
    source_name: str = Field(description="File name of the analysed log")
    source_kind: Literal["sample", "upload"]
    role: Role
    started_at: datetime
    finished_at: datetime | None = None
    preprocess: PreprocessResult | None = None
    issues: list[Issue] = Field(default_factory=list)
    remediations: list[Remediation] = Field(default_factory=list)
    runbook: Runbook | None = None
    approval: ApprovalDecision | None = None
    jira_tickets: list[JiraTicket] = Field(default_factory=list)
    slack: SlackResult | None = None
    trace: list[AgentTrace] = Field(default_factory=list)
    error: str | None = Field(default=None, description="Friendly message if a step failed")

    def severity_counts(self) -> dict[Severity, int]:
        """Count issues per severity (all four severities are always present)."""
        counts = dict.fromkeys(SEVERITY_ORDER, 0)
        for issue in self.issues:
            counts[issue.severity] += 1
        return counts

    def total_duration_ms(self) -> int:
        """Total working time of all steps (time spent waiting for a human is not included)."""
        return sum(step.duration_ms for step in self.trace)


def sort_by_severity(issues: list[Issue]) -> list[Issue]:
    """Return issues ordered from most to least severe (stable for equal severity)."""
    return sorted(issues, key=lambda issue: SEVERITY_ORDER.index(issue.severity))


def describe_severity_counts(issues: list[Issue]) -> str:
    """Return a short text such as ``2 critical, 1 high`` (empty severities are left out)."""
    parts = []
    for severity in SEVERITY_ORDER:
        count = sum(1 for issue in issues if issue.severity == severity)
        if count:
            parts.append(f"{count} {severity.value}")
    return ", ".join(parts)
