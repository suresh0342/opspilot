"""The shared state of the LangGraph pipeline and the list of its steps.

The state holds plain JSON-style data (dicts, lists, strings, numbers), not
Pydantic objects. LangGraph saves a checkpoint of the state while a run is
paused for human approval, and plain data can always be saved and restored
safely. Each graph node converts the pieces it needs into Pydantic models
(which validates them again) and stores its results with ``model_dump``.
"""

import operator
from typing import Annotated, Any, NamedTuple, TypedDict


class PipelineState(TypedDict, total=False):
    """Everything a run knows. ``total=False`` means every key is optional."""

    # --- Inputs, set once when a run starts ---------------------------------
    run_id: str
    source_name: str  # file name of the log
    source_kind: str  # "sample" or "upload"
    role: str  # "guest" or "operator" (decides whether Slack/JIRA calls are real)
    raw_log: str  # the log text to analyse
    started_at: str  # ISO timestamp

    # --- Results, each written by exactly one step --------------------------
    preprocess: dict[str, Any]  # models.PreprocessResult
    issues: list[dict[str, Any]]  # models.Issue
    remediations: list[dict[str, Any]]  # models.Remediation
    runbook: dict[str, Any]  # models.Runbook
    approval: dict[str, Any]  # models.ApprovalDecision
    jira_tickets: list[dict[str, Any]]  # models.JiraTicket
    slack: dict[str, Any]  # models.SlackResult

    # --- Bookkeeping ---------------------------------------------------------
    # Each step appends one models.AgentTrace row. ``operator.add`` tells
    # LangGraph to join the lists instead of replacing the old one.
    trace: Annotated[list[dict[str, Any]], operator.add]
    # Friendly message set when a step fails. Later steps see it and skip.
    error: str


class Step(NamedTuple):
    """One step of the pipeline, as shown in the live agent trace."""

    key: str
    label: str
    description: str
    uses_llm: bool


# The pipeline in running order. Steps "approval" and "jira" only run when at
# least one critical issue was found.
PIPELINE_STEPS: tuple[Step, ...] = (
    Step(
        "preprocessor",
        "Pre-processor",
        "Masks sensitive values, then groups repeated errors",
        False,
    ),
    Step("classifier", "Log Classifier Agent", "Turns error groups into classified issues", True),
    Step("remediation", "Remediation Agent", "Finds a root cause and fix for each issue", True),
    Step("cookbook", "Cookbook Agent", "Writes one runbook checklist", True),
    Step("approval", "Human approval gate", "Waits for a decision on critical issues", False),
    Step("jira", "JIRA Agent", "Creates a ticket for each approved critical issue", False),
    Step("notifier", "Notification Agent", "Sends the summary to Slack", False),
)

# Steps that are skipped when no critical issue exists.
CRITICAL_ONLY_STEPS: frozenset[str] = frozenset({"approval", "jira"})
