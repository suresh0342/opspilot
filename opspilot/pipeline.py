"""Runs the pipeline graph and reports progress in a simple form.

The Streamlit UI and the command-line tool both use ``PipelineRunner``. It
hides the LangGraph details behind a few small steps::

    runner.begin(run_id, raw_log=..., source_name=..., source_kind=..., role=...)
    for row in runner.advance(run_id):      # one AgentTrace row per progress event
        show(row)
    if runner.status(run_id) is RunStatus.AWAITING_APPROVAL:
        runner.decide(run_id, decision)     # the human's choice
        for row in runner.advance(run_id):
            show(row)
    result = runner.result(run_id)          # everything the run produced
    runner.forget(run_id)                   # free the memory

``advance`` can be called again at any time. If the caller stopped listening
half-way (Streamlit does this when the user clicks something during a run),
the next call simply continues from the last finished step.

The command line and the scripts have no human at the approval gate. They use
``advance_unattended``, which decides by rule and runs to the end.
"""

import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from opspilot.graph import GENERIC_FAILURE, SKIPPED_AFTER_FAILURE, PipelineDeps, build_graph
from opspilot.logging_setup import get_logger, log_event, log_failure
from opspilot.models import AgentStatus, AgentTrace, ApprovalDecision, Role, RunResult
from opspilot.state import CRITICAL_ONLY_STEPS, PIPELINE_STEPS

logger = get_logger(__name__)

# The two kinds of stream output the runner listens to:
#   "updates" - the state keys a step returned when it finished,
#   "custom"  - the "this step is running now" events sent by the steps.
STREAM_MODES = ["updates", "custom"]
# LangGraph reports a pause for human input under this key in an "updates" item.
INTERRUPT_KEY = "__interrupt__"


class RunStatus(StrEnum):
    """Where a run is in its life cycle."""

    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    FINISHED = "finished"


@dataclass
class _Run:
    """What the runner remembers about one run."""

    initial_state: dict[str, Any] | None  # set until the run has been started
    status: RunStatus = RunStatus.RUNNING
    pending_issue_ids: list[str] = field(default_factory=list)  # waiting for a decision
    decision: ApprovalDecision | None = None  # given, but not yet passed to the graph
    finished_at: datetime | None = None
    crashed: bool = False


def new_run_id() -> str:
    """Return a new unique run ID."""
    return f"run-{uuid.uuid4().hex[:12]}"


class PipelineRunner:
    """Starts runs and turns the graph's stream into ``AgentTrace`` rows."""

    def __init__(self, deps: PipelineDeps) -> None:
        """Build the graph once. The checkpointer keeps each run's state in memory."""
        self._graph = build_graph(deps, checkpointer=InMemorySaver())
        self._runs: dict[str, _Run] = {}

    def begin(
        self, run_id: str, *, raw_log: str, source_name: str, source_kind: str, role: Role
    ) -> None:
        """Register a new run. Nothing is executed until ``advance`` is called."""
        log_event(logger, "run_started", run_id=run_id, role=role.value, source_kind=source_kind)
        self._runs[run_id] = _Run(
            initial_state={
                "run_id": run_id,
                "source_name": source_name,
                "source_kind": source_kind,
                "role": role.value,
                "raw_log": raw_log,
                "started_at": datetime.now(UTC).isoformat(),
            }
        )

    def status(self, run_id: str) -> RunStatus:
        """Return the current status of a run."""
        return self._runs[run_id].status

    def pending_approval(self, run_id: str) -> list[str]:
        """Return the IDs of the critical issues that wait for a human decision."""
        return list(self._runs[run_id].pending_issue_ids)

    def decide(self, run_id: str, decision: ApprovalDecision) -> None:
        """Record the human decision. The next ``advance`` call continues the run with it."""
        run = self._runs[run_id]
        if run.status is not RunStatus.AWAITING_APPROVAL:
            return
        run.decision = decision
        run.pending_issue_ids = []
        run.status = RunStatus.RUNNING
        log_event(
            logger, "approval_decided", run_id=run_id, approved=len(decision.approved_issue_ids)
        )

    def advance(self, run_id: str) -> Iterator[AgentTrace]:
        """Run (or continue) the pipeline and yield a row for every progress event.

        The generator ends when the run is finished or waits for approval. If
        the caller stops reading early, the status stays ``RUNNING`` and a
        later call continues.
        """
        run = self._runs[run_id]
        if run.status is not RunStatus.RUNNING:
            return
        paused = False
        # After the decision the approval gate starts again from its first line
        # and announces a second time that it is waiting (see graph._approval_node).
        # That repeated announcement is not passed on.
        repeated = AgentStatus.AWAITING_APPROVAL if run.decision is not None else None
        try:
            for chunk in self._graph.stream(
                self._next_input(run), self._config(run_id), stream_mode=STREAM_MODES, version="v2"
            ):
                waiting_for = _interrupt_issue_ids(chunk)
                if waiting_for is not None:
                    run.pending_issue_ids = waiting_for
                    paused = True
                    continue
                for row in _rows_in_chunk(chunk):
                    if row.status is not repeated:
                        yield row
        except Exception as error:  # last safety net: the caller must never see a raw error
            run.crashed = True
            log_failure(logger, "run_crashed", error, run_id=run_id)
        if paused:
            run.status = RunStatus.AWAITING_APPROVAL
            log_event(logger, "run_awaiting_approval", run_id=run_id)
            return
        run.status = RunStatus.FINISHED
        run.finished_at = datetime.now(UTC)
        log_event(logger, "run_finished", run_id=run_id)

    def advance_unattended(self, run_id: str, *, approve_all: bool = True) -> Iterator[AgentTrace]:
        """Run the pipeline to the end without a human and yield the progress rows.

        At the approval gate every critical issue is approved, or none of them
        when ``approve_all`` is False.
        """
        yield from self.advance(run_id)
        if self.status(run_id) is RunStatus.AWAITING_APPROVAL:
            approved = self.pending_approval(run_id) if approve_all else []
            self.decide(run_id, ApprovalDecision(approved_issue_ids=approved))
            yield from self.advance(run_id)

    def result(self, run_id: str) -> RunResult:
        """Return everything the run has produced so far as one validated object."""
        run = self._runs[run_id]
        values = self._graph.get_state(self._config(run_id)).values
        trace = [AgentTrace.model_validate(row) for row in values.get("trace", [])]
        if run.status is RunStatus.AWAITING_APPROVAL:
            trace.append(AgentTrace(agent="approval", status=AgentStatus.AWAITING_APPROVAL))
        error = values.get("error") or (GENERIC_FAILURE if run.crashed else None)
        return RunResult(
            run_id=run_id,
            source_name=values.get("source_name", "log"),
            source_kind=values.get("source_kind", "upload"),
            role=values.get("role", Role.GUEST.value),
            started_at=values.get("started_at", datetime.now(UTC).isoformat()),
            finished_at=run.finished_at,
            preprocess=values.get("preprocess"),
            issues=values.get("issues", []),
            remediations=values.get("remediations", []),
            runbook=values.get("runbook"),
            approval=values.get("approval"),
            jira_tickets=values.get("jira_tickets", []),
            slack=values.get("slack"),
            trace=complete_trace(
                trace, has_critical=_has_critical(values), failed=error is not None
            ),
            error=error,
        )

    def forget(self, run_id: str) -> None:
        """Delete everything remembered about a run to free memory."""
        self._graph.checkpointer.delete_thread(run_id)
        self._runs.pop(run_id, None)

    @staticmethod
    def _config(run_id: str) -> dict[str, Any]:
        # LangGraph keeps one saved state per "thread"; each run is its own thread.
        return {"configurable": {"thread_id": run_id}}

    @staticmethod
    def _next_input(run: _Run) -> object:
        """Return what to send to the graph for the next stretch of work."""
        if run.initial_state is not None:  # first call: start the run
            graph_input, run.initial_state = run.initial_state, None
            return graph_input
        if run.decision is not None:  # after the approval gate: resume with the decision
            decision, run.decision = run.decision, None
            return Command(resume=decision.model_dump(mode="json"))
        return None  # continue from the last saved checkpoint


def _interrupt_issue_ids(chunk: dict[str, Any]) -> list[str] | None:
    """Return the issue IDs of an approval pause, or None for any other stream item."""
    if chunk["type"] != "updates" or INTERRUPT_KEY not in chunk["data"]:
        return None
    pause = chunk["data"][INTERRUPT_KEY][0]  # the approval gate raises exactly one
    return list(pause.value.get("issue_ids", []))


def _rows_in_chunk(chunk: dict[str, Any]) -> Iterator[AgentTrace]:
    """Yield the trace rows contained in one item of the graph's stream."""
    if chunk["type"] == "custom":
        yield AgentTrace.model_validate(chunk["data"])
        return
    # An "updates" chunk maps each step name to the state keys that step returned.
    for update in chunk["data"].values():
        if isinstance(update, dict):
            for row in update.get("trace", []):
                yield AgentTrace.model_validate(row)


def _has_critical(values: dict[str, Any]) -> bool:
    return any(issue.get("severity") == "critical" for issue in values.get("issues", []))


def complete_trace(
    trace: list[AgentTrace], *, has_critical: bool, failed: bool = False
) -> list[AgentTrace]:
    """Return one row per pipeline step that ran or was deliberately skipped.

    A step without a row gets a ``SKIPPED`` row that says why: the run failed
    before it, or the step only exists for critical issues and there are none.
    This way the trace always tells the whole story.
    """
    latest = {row.agent: row for row in trace}  # the last row of a step wins
    completed = []
    for step in PIPELINE_STEPS:
        if step.key in latest:
            completed.append(latest[step.key])
        elif failed:
            completed.append(_skipped(step.key, SKIPPED_AFTER_FAILURE))
        elif step.key in CRITICAL_ONLY_STEPS and not has_critical:
            completed.append(_skipped(step.key, "Not needed: no critical issues were found."))
    return completed


def _skipped(step_key: str, reason: str) -> AgentTrace:
    return AgentTrace(agent=step_key, status=AgentStatus.SKIPPED, output_summary=reason)
