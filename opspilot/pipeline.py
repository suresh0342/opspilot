"""Runs the pipeline graph and reports progress in a simple form.

The Streamlit UI and the command-line tool both use ``PipelineRunner``. It
hides the LangGraph details behind four small steps::

    runner.begin(run_id, raw_log=..., source_name=..., source_kind=..., role=...)
    for row in runner.advance(run_id):      # one AgentTrace row per progress event
        show(row)
    result = runner.result(run_id)          # everything the run produced
    runner.forget(run_id)                   # free the memory

``advance`` can be called again at any time. If the caller stopped listening
half-way (Streamlit does this when the user clicks something during a run),
the next call simply continues from the last finished step.
"""

import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from langgraph.checkpoint.memory import InMemorySaver

from opspilot.graph import GENERIC_FAILURE, PipelineDeps, build_graph
from opspilot.logging_setup import get_logger, log_event
from opspilot.models import AgentStatus, AgentTrace, Role, RunResult
from opspilot.state import CRITICAL_ONLY_STEPS, PIPELINE_STEPS

logger = get_logger(__name__)

# The two kinds of stream output the runner listens to:
#   "updates" - the state keys a step returned when it finished,
#   "custom"  - the "this step is running now" events sent by the steps.
STREAM_MODES = ["updates", "custom"]


class RunStatus(StrEnum):
    """Where a run is in its life cycle."""

    RUNNING = "running"
    FINISHED = "finished"


@dataclass
class _Run:
    """What the runner remembers about one run."""

    initial_state: dict[str, Any] | None  # set until the run has been started
    status: RunStatus = RunStatus.RUNNING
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

    def advance(self, run_id: str) -> Iterator[AgentTrace]:
        """Run (or continue) the pipeline and yield a row for every progress event.

        The generator ends when the run is finished. If the caller stops
        reading early, the status stays ``RUNNING`` and a later call continues.
        """
        run = self._runs[run_id]
        if run.status is RunStatus.FINISHED:
            return
        # The first call sends the initial state. Later calls send None, which
        # tells LangGraph to continue from its last saved checkpoint.
        graph_input, run.initial_state = run.initial_state, None
        try:
            for chunk in self._graph.stream(
                graph_input, self._config(run_id), stream_mode=STREAM_MODES, version="v2"
            ):
                yield from _rows_in_chunk(chunk)
        except Exception as error:  # last safety net: the caller must never see a raw error
            run.crashed = True
            log_event(logger, "run_crashed", run_id=run_id, error_type=type(error).__name__)
        run.status = RunStatus.FINISHED
        run.finished_at = datetime.now(UTC)
        log_event(logger, "run_finished", run_id=run_id)

    def result(self, run_id: str) -> RunResult:
        """Return everything the run has produced so far as one validated object."""
        run = self._runs[run_id]
        values = self._graph.get_state(self._config(run_id)).values
        trace = [AgentTrace.model_validate(row) for row in values.get("trace", [])]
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
            trace=complete_trace(trace, has_critical=_has_critical(values)),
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


def complete_trace(trace: list[AgentTrace], *, has_critical: bool) -> list[AgentTrace]:
    """Return one row per pipeline step that ran or was deliberately skipped.

    Steps that only exist for critical issues get a ``SKIPPED`` row when there
    are none, so the trace always tells the whole story.
    """
    latest = {row.agent: row for row in trace}  # the last row of a step wins
    completed = []
    for step in PIPELINE_STEPS:
        if step.key in latest:
            completed.append(latest[step.key])
        elif step.key in CRITICAL_ONLY_STEPS and not has_critical:
            completed.append(
                AgentTrace(
                    agent=step.key,
                    status=AgentStatus.SKIPPED,
                    output_summary="Not needed: no critical issues were found.",
                )
            )
    return completed
