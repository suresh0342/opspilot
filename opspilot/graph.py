"""The LangGraph state machine that connects the pipeline steps.

    START -> preprocessor -> classifier -> remediation -> cookbook
                                                              |
                         critical issues? --- yes ---> approval (waits for a human)
                                |                             |
                                no                            v
                                |                           jira
                                v                             |
                             notifier <-----------------------+
                                |
                               END

Each step is an ordinary function that reads the shared state and returns the
part of the state it produced. ``_traced`` wraps a step so that it reports its
progress for the live trace, is timed, and can never crash the run: a failure
becomes a friendly message in ``state["error"]`` and the remaining steps skip
themselves.
"""

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from typing import Any

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.config import get_stream_writer
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph
from langgraph.types import interrupt
from pydantic import ValidationError

from opspilot.agents.classifier import classify_issues
from opspilot.agents.cookbook import write_runbook
from opspilot.agents.jira_agent import create_jira_tickets
from opspilot.agents.notifier import send_notification
from opspilot.agents.remediation import propose_remediations
from opspilot.audit import AuditAction, AuditFn, no_audit
from opspilot.config import Settings
from opspilot.errors import LLMUnavailableError, OpsPilotError, UploadError
from opspilot.llm import LLM_NOT_CONFIGURED, StructuredLLM
from opspilot.logging_setup import get_logger, log_event, log_failure
from opspilot.models import (
    AgentStatus,
    AgentTrace,
    ApprovalDecision,
    Issue,
    JiraTicket,
    PreprocessResult,
    Remediation,
    Role,
    Severity,
    describe_severity_counts,
)
from opspilot.preprocessor import PROBLEM_LEVELS, health_unknown, preprocess_log
from opspilot.state import PipelineState
from opspilot.wording import plural

logger = get_logger(__name__)

GENERIC_FAILURE = "Something went wrong in this step. Please try again."
SKIPPED_AFTER_FAILURE = "Skipped because an earlier step failed."
UNRECOGNISED_LOG = (
    "OpsPilot does not recognise the format of this file and found no error words in it, "
    "so it cannot tell whether the system is healthy. It reads logs whose lines carry a "
    "level such as ERROR, WARN or INFO, and nginx and Kubernetes logs. "
    "Try one of the samples to see the expected format."
)

# A step returns the state keys it produced plus a one-line summary for the trace.
StepResult = tuple[dict[str, Any], str]


@dataclass(frozen=True)
class PipelineDeps:
    """Everything the pipeline needs from the outside world.

    Passing these in (instead of creating them inside the steps) lets tests
    run the whole graph with a fake LLM and no network.
    """

    settings: Settings
    llm: StructuredLLM | None = None
    audit: AuditFn = no_audit


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------


def _trace_row(key: str, status: AgentStatus, **details: Any) -> dict[str, Any]:  # noqa: ANN401
    """Build one trace row as plain data (the form stored in the graph state)."""
    return AgentTrace(agent=key, status=status, **details).model_dump(mode="json")


def _require_llm(deps: PipelineDeps) -> StructuredLLM:
    if deps.llm is None:
        raise LLMUnavailableError(LLM_NOT_CONFIGURED)
    return deps.llm


def _load_issues(state: PipelineState) -> list[Issue]:
    return [Issue.model_validate(item) for item in state.get("issues", [])]


def _load_remediations(state: PipelineState) -> list[Remediation]:
    return [Remediation.model_validate(item) for item in state.get("remediations", [])]


def _load_tickets(state: PipelineState) -> list[JiraTicket]:
    return [JiraTicket.model_validate(item) for item in state.get("jira_tickets", [])]


def _role(state: PipelineState) -> Role:
    """Return the role the run was started with. Anything unexpected counts as guest."""
    try:
        return Role(state.get("role", Role.GUEST.value))
    except ValueError:
        return Role.GUEST


def _critical_issue_ids(state: PipelineState) -> list[str]:
    return [
        issue["id"]
        for issue in state.get("issues", [])
        if issue.get("severity") == Severity.CRITICAL.value
    ]


def _traced(
    key: str,
    describe_input: Callable[[PipelineState], str],
    work: Callable[[PipelineState], StepResult],
) -> Callable[[PipelineState], dict[str, Any]]:
    """Turn a step function into a graph node that reports progress and never raises."""

    def node(state: PipelineState) -> dict[str, Any]:
        if state.get("error"):
            skipped = _trace_row(key, AgentStatus.SKIPPED, output_summary=SKIPPED_AFTER_FAILURE)
            return {"trace": [skipped]}

        input_summary = describe_input(state)
        # A "custom" stream event: the UI shows this step as running right away.
        get_stream_writer()(_trace_row(key, AgentStatus.RUNNING, input_summary=input_summary))

        started = time.perf_counter()
        update: dict[str, Any] = {}
        try:
            update, output_summary = work(state)
            status = AgentStatus.DONE
        except OpsPilotError as error:
            # Our own errors already carry a message that is safe to show.
            log_failure(logger, "step_failed", error, level=logging.WARNING, step=key)
            status, output_summary = AgentStatus.FAILED, error.user_message
        except Exception as error:  # a bug in one step must not crash the whole app
            log_failure(logger, "step_crashed", error, step=key)
            status, output_summary = AgentStatus.FAILED, GENERIC_FAILURE
        duration_ms = int((time.perf_counter() - started) * 1000)

        if status is AgentStatus.FAILED:
            update = {"error": output_summary}
        log_event(logger, "step_finished", step=key, status=status.value, duration_ms=duration_ms)
        row = _trace_row(
            key,
            status,
            input_summary=input_summary,
            output_summary=output_summary,
            duration_ms=duration_ms,
        )
        return {**update, "trace": [row]}

    return node


# --------------------------------------------------------------------------
# Steps 0 to 3: pre-processor and the three LLM agents
# --------------------------------------------------------------------------


def _preprocess_step(state: PipelineState) -> StepResult:
    result = preprocess_log(state.get("raw_log", ""))
    if health_unknown(result):
        # Nothing was found, but hardly anything was understood either. Reporting
        # "no issues" would be a false all-clear, so the run stops with an explanation.
        raise UploadError(UNRECOGNISED_LOG)
    problem_lines = sum(result.level_counts.get(level, 0) for level in PROBLEM_LEVELS)
    masked = sum(result.masked_counts.values())
    summary = (
        f"{result.total_lines:,} lines read, {problem_lines:,} errors and warnings "
        f"in {result.total_groups} groups, {plural(masked, 'sensitive value')} masked"
    )
    if result.truncated:
        summary += " (large input: only part of it is analysed)"
    # The raw log is no longer needed after this step, so it is dropped from the state.
    return {"preprocess": result.model_dump(mode="json"), "raw_log": ""}, summary


def _classify_step(state: PipelineState, deps: PipelineDeps) -> StepResult:
    preprocess = PreprocessResult.model_validate(state["preprocess"])
    if not preprocess.groups:
        return {"issues": []}, "No errors or warnings in this log, so there is nothing to classify."
    issues = classify_issues(preprocess, _require_llm(deps))
    summary = f"{len(issues)} issues: {describe_severity_counts(issues)}" if issues else "No issues"
    return {"issues": [issue.model_dump(mode="json") for issue in issues]}, summary


def _remediate_step(state: PipelineState, deps: PipelineDeps) -> StepResult:
    issues = _load_issues(state)
    if not issues:
        return {"remediations": []}, "No issues, so no fixes are needed."
    remediations = propose_remediations(issues, _require_llm(deps))
    average = sum(item.confidence for item in remediations) / len(remediations)
    summary = f"{len(remediations)} fixes proposed, average confidence {average:.0%}"
    return {"remediations": [item.model_dump(mode="json") for item in remediations]}, summary


def _cookbook_step(state: PipelineState, deps: PipelineDeps) -> StepResult:
    issues = _load_issues(state)
    # With no issues the Cookbook Agent returns a fixed "nothing to do" runbook
    # without calling the LLM, so a missing LLM is fine in that case.
    llm = _require_llm(deps) if issues else deps.llm
    runbook = write_runbook(
        issues, _load_remediations(state), llm, source_name=state.get("source_name", "log")
    )
    steps = runbook.markdown.count("- [ ]")
    return {"runbook": runbook.model_dump(mode="json")}, f"Runbook written with {steps} steps"


# --------------------------------------------------------------------------
# Step 4: human approval gate
# --------------------------------------------------------------------------


def _route_after_cookbook(state: PipelineState) -> str:
    """Decide what follows the runbook: critical issues need a human decision first."""
    if state.get("error") or not _critical_issue_ids(state):
        return "notifier"
    return "approval"


def _read_decision(answer: object, critical_ids: list[str]) -> ApprovalDecision:
    """Turn the caller's answer into a clean decision.

    Only critical issues of this run can be approved. Everything that is not
    explicitly approved counts as rejected, also when the answer is unusable.
    """
    try:
        requested = ApprovalDecision.model_validate(answer).approved_issue_ids
    except ValidationError:
        requested = []
    approved = [issue_id for issue_id in critical_ids if issue_id in requested]
    rejected = [issue_id for issue_id in critical_ids if issue_id not in approved]
    return ApprovalDecision(approved_issue_ids=approved, rejected_issue_ids=rejected)


def _approval_node(state: PipelineState, deps: PipelineDeps) -> dict[str, Any]:
    """Pause the run until a human decides which critical issues may become tickets."""
    critical_ids = _critical_issue_ids(state)
    waiting = f"{len(critical_ids)} critical issue(s) need a decision"
    get_stream_writer()(
        _trace_row("approval", AgentStatus.AWAITING_APPROVAL, input_summary=waiting)
    )

    # interrupt() stops the graph here and hands its argument to the caller.
    # When the caller resumes the run, this function starts again from the top
    # and interrupt() returns the caller's answer. The lines above therefore
    # run twice. They only report progress, which is harmless to repeat. The
    # audit entries are written below, so each of them is written once.
    answer = interrupt({"issue_ids": critical_ids})

    decision = _read_decision(answer, critical_ids)
    role = _role(state)
    if role is Role.OPERATOR:
        # A guest's choice only leads to dry-run previews, so only real
        # (operator) decisions are written to the audit log.
        run_id = state.get("run_id", "run")
        for issue_id in decision.approved_issue_ids:
            deps.audit(role.value, AuditAction.TICKET_APPROVED, f"{run_id}/{issue_id}")
        for issue_id in decision.rejected_issue_ids:
            deps.audit(role.value, AuditAction.TICKET_REJECTED, f"{run_id}/{issue_id}")
    summary = (
        f"{len(decision.approved_issue_ids)} approved, {len(decision.rejected_issue_ids)} rejected"
    )
    row = _trace_row("approval", AgentStatus.DONE, input_summary=waiting, output_summary=summary)
    return {"approval": decision.model_dump(mode="json"), "trace": [row]}


# --------------------------------------------------------------------------
# Steps 5 and 6: JIRA tickets and the Slack notification
# --------------------------------------------------------------------------


def _jira_step(state: PipelineState, deps: PipelineDeps) -> StepResult:
    approval = ApprovalDecision.model_validate(state.get("approval", {}))
    # The role is passed down: the JIRA client itself refuses real calls for guests.
    tickets = create_jira_tickets(
        _load_issues(state),
        _load_remediations(state),
        approval,
        role=_role(state),
        settings=deps.settings,
        source_kind=state.get("source_kind", "upload"),
        audit=deps.audit,
    )
    # A created ticket has a key, except in the rare case that JIRA did not send one.
    created = [ticket.key or "key unknown" for ticket in tickets if not ticket.dry_run]
    if not tickets:
        summary = "No tickets: no critical issue was approved."
    elif created:
        summary = f"{len(created)} ticket(s) created: {', '.join(created)}"
        if len(created) < len(tickets):
            summary += f" ({len(tickets) - len(created)} shown as dry run)"
    else:
        summary = f"{len(tickets)} ticket(s) prepared as a dry run (nothing was sent)"
    return {"jira_tickets": [ticket.model_dump(mode="json") for ticket in tickets]}, summary


def _notify_step(state: PipelineState, deps: PipelineDeps) -> StepResult:
    # The role is passed down: the Slack client itself refuses real posts for guests.
    result = send_notification(
        _load_issues(state),
        _load_remediations(state),
        _load_tickets(state),
        source_name=state.get("source_name", "log"),
        lines_analysed=state.get("preprocess", {}).get("total_lines", 0),
        role=_role(state),
        settings=deps.settings,
        audit=deps.audit,
    )
    summary = "Summary prepared as a dry run (nothing was sent)" if result.dry_run else result.note
    return {"slack": result.model_dump(mode="json")}, summary


# --------------------------------------------------------------------------
# One-line descriptions of each step's input, shown in the live trace
# --------------------------------------------------------------------------


def _describe_log(state: PipelineState) -> str:
    return f"{state.get('source_name', 'log')} ({len(state.get('raw_log', '')):,} characters)"


def _describe_groups(state: PipelineState) -> str:
    groups = state.get("preprocess", {}).get("groups", [])
    return f"{len(groups)} error groups with sample lines"


def _describe_issues(state: PipelineState) -> str:
    return f"{len(state.get('issues', []))} classified issues with evidence"


def _describe_issues_and_fixes(state: PipelineState) -> str:
    return f"{len(state.get('issues', []))} issues and {len(state.get('remediations', []))} fixes"


def _describe_approval(state: PipelineState) -> str:
    approved = state.get("approval", {}).get("approved_issue_ids", [])
    return f"{len(approved)} approved critical issue(s)"


def _describe_summary(state: PipelineState) -> str:
    return (
        f"{len(state.get('issues', []))} issues, "
        f"{len(state.get('jira_tickets', []))} JIRA ticket(s)"
    )


# --------------------------------------------------------------------------
# Wiring
# --------------------------------------------------------------------------


def build_graph(
    deps: PipelineDeps, checkpointer: BaseCheckpointSaver | None = None
) -> CompiledStateGraph:
    """Build and compile the pipeline graph.

    Args:
        deps: the LLM client, settings and audit function the steps should use.
        checkpointer: where LangGraph saves the state between steps. It is
            required for the approval gate, which pauses and later resumes a run.
    """
    builder = StateGraph(PipelineState)
    builder.add_node("preprocessor", _traced("preprocessor", _describe_log, _preprocess_step))
    builder.add_node(
        "classifier", _traced("classifier", _describe_groups, partial(_classify_step, deps=deps))
    )
    builder.add_node(
        "remediation", _traced("remediation", _describe_issues, partial(_remediate_step, deps=deps))
    )
    builder.add_node(
        "cookbook",
        _traced("cookbook", _describe_issues_and_fixes, partial(_cookbook_step, deps=deps)),
    )
    builder.add_node("approval", partial(_approval_node, deps=deps))
    builder.add_node("jira", _traced("jira", _describe_approval, partial(_jira_step, deps=deps)))
    builder.add_node(
        "notifier", _traced("notifier", _describe_summary, partial(_notify_step, deps=deps))
    )

    builder.add_edge(START, "preprocessor")
    builder.add_edge("preprocessor", "classifier")
    builder.add_edge("classifier", "remediation")
    builder.add_edge("remediation", "cookbook")
    # The conditional edge: with no critical issues, steps 4 and 5 are skipped.
    builder.add_conditional_edges(
        "cookbook", _route_after_cookbook, {"approval": "approval", "notifier": "notifier"}
    )
    builder.add_edge("approval", "jira")
    builder.add_edge("jira", "notifier")
    builder.add_edge("notifier", END)
    return builder.compile(checkpointer=checkpointer)
