"""The LangGraph state machine that connects the pipeline steps.

    START -> preprocessor -> classifier -> remediation -> cookbook -> END

Each step is an ordinary function that reads the shared state and returns the
part of the state it produced. ``_traced`` wraps every step so that it reports
its progress for the live trace, is timed, and can never crash the run: a
failure becomes a friendly message in ``state["error"]`` and the remaining
steps skip themselves.
"""

import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from typing import Any

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.config import get_stream_writer
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from opspilot.agents.classifier import classify_issues
from opspilot.agents.cookbook import write_runbook
from opspilot.agents.remediation import propose_remediations
from opspilot.audit import AuditFn, no_audit
from opspilot.config import Settings
from opspilot.errors import LLMUnavailableError, OpsPilotError
from opspilot.llm import StructuredLLM
from opspilot.logging_setup import get_logger, log_event
from opspilot.models import (
    SEVERITY_ORDER,
    AgentStatus,
    AgentTrace,
    Issue,
    PreprocessResult,
    Remediation,
)
from opspilot.preprocessor import preprocess_log
from opspilot.state import PipelineState

logger = get_logger(__name__)

GENERIC_FAILURE = "Something went wrong in this step. Please try again."
LLM_NOT_CONFIGURED = (
    "Live analysis is not configured. Use 'Replay saved run' to see a full example."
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


def describe_severities(issues: list[Issue]) -> str:
    """Return a short text such as ``2 critical, 1 high`` (empty severities are left out)."""
    parts = []
    for severity in SEVERITY_ORDER:
        count = sum(1 for issue in issues if issue.severity == severity)
        if count:
            parts.append(f"{count} {severity.value}")
    return ", ".join(parts)


def _traced(
    key: str,
    describe_input: Callable[[PipelineState], str],
    work: Callable[[PipelineState], StepResult],
) -> Callable[[PipelineState], dict[str, Any]]:
    """Turn a step function into a graph node that reports progress and never raises."""

    def node(state: PipelineState) -> dict[str, Any]:
        if state.get("error"):
            skipped = _trace_row(
                key, AgentStatus.SKIPPED, output_summary="Skipped because an earlier step failed."
            )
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
            log_event(logger, "step_failed", step=key, error_type=type(error).__name__)
            status, output_summary = AgentStatus.FAILED, error.user_message
        except Exception as error:  # a bug in one step must not crash the whole app
            log_event(logger, "step_crashed", step=key, error_type=type(error).__name__)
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
# The steps
# --------------------------------------------------------------------------


def _preprocess_step(state: PipelineState) -> StepResult:
    result = preprocess_log(state.get("raw_log", ""))
    summary = (
        f"{result.total_lines:,} lines read, {result.total_groups} groups of repeated "
        f"errors and warnings found"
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
    summary = f"{len(issues)} issues: {describe_severities(issues)}" if issues else "No issues"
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


# --------------------------------------------------------------------------
# Wiring
# --------------------------------------------------------------------------


def build_graph(
    deps: PipelineDeps, checkpointer: BaseCheckpointSaver | None = None
) -> CompiledStateGraph:
    """Build and compile the pipeline graph.

    Args:
        deps: the LLM client, settings and audit function the steps should use.
        checkpointer: where LangGraph saves the state between steps.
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

    builder.add_edge(START, "preprocessor")
    builder.add_edge("preprocessor", "classifier")
    builder.add_edge("classifier", "remediation")
    builder.add_edge("remediation", "cookbook")
    builder.add_edge("cookbook", END)
    return builder.compile(checkpointer=checkpointer)
