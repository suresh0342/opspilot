"""End-to-end tests of the pipeline graph with a fake LLM (no network)."""

import pytest

from opspilot import graph as graph_module
from opspilot.errors import LLMUnavailableError
from opspilot.graph import GENERIC_FAILURE, PipelineDeps
from opspilot.models import AgentStatus, Role, Severity
from opspilot.pipeline import PipelineRunner, RunStatus, new_run_id
from opspilot.preprocessor import preprocess_log
from tests.factories import make_settings
from tests.fakes import FakeLLM

LOG_WITH_PROBLEMS = "\n".join(
    [
        "2026-11-24T02:14:07.113Z INFO [orders-api] request completed in 42 ms",
        "2026-11-24T02:14:08.113Z ERROR [orders-api] connection pool exhausted after 30000 ms",
        "2026-11-24T02:14:09.113Z ERROR [orders-api] connection pool exhausted after 30001 ms",
        "2026-11-24T02:14:10.113Z WARN [cache] eviction rate above threshold: 0.92",
    ]
)
HEALTHY_LOG = "\n".join(
    [
        "2026-11-24T02:14:07.113Z INFO [orders-api] request completed in 42 ms",
        "2026-11-24T02:14:08.113Z INFO [orders-api] request completed in 40 ms",
    ]
)
LLM_STEPS = ["classifier", "remediation", "cookbook"]


def scripted_llm(first_severity: str = "critical") -> FakeLLM:
    """A fake LLM with one valid answer for each of the three LLM agents."""
    groups = {group.service: group.group_id for group in preprocess_log(LOG_WITH_PROBLEMS).groups}
    classifier_answer = {
        "issues": [
            {
                "title": "Database connection pool exhausted",
                "category": "resource_exhaustion",
                "severity": first_severity,
                "affected_service": "orders-api",
                "summary": "Requests fail because no database connection is free.",
                "group_ids": [groups["orders-api"]],
            },
            {
                "title": "Cache eviction rate above threshold",
                "category": "performance",
                "severity": "low",
                "affected_service": "cache",
                "summary": "The cache evicts entries faster than the target rate.",
                "group_ids": [groups["cache"]],
            },
        ]
    }
    remediation_answer = {
        "remediations": [
            {
                "issue_id": issue_id,
                "root_cause_hypothesis": "Connections are held longer than the pool timeout.",
                "fix_steps": ["Find the slow query", "Raise the pool size"],
                "rationale": "Freeing connections lets waiting requests proceed.",
                "confidence": 0.8,
            }
            for issue_id in ("ISSUE-1", "ISSUE-2")
        ]
    }
    runbook_answer = {
        "title": "Runbook: orders-api incident",
        "overview": "The orders API ran out of database connections.",
        "sections": [{"heading": "Stabilise", "steps": ["Stop the slow query", "Check the pool"]}],
    }
    return FakeLLM(classifier_answer, remediation_answer, runbook_answer)


def start_run(llm, log: str = LOG_WITH_PROBLEMS) -> tuple[PipelineRunner, str]:
    runner = PipelineRunner(PipelineDeps(settings=make_settings(), llm=llm))
    run_id = new_run_id()
    runner.begin(
        run_id, raw_log=log, source_name="orders.log", source_kind="upload", role=Role.GUEST
    )
    return runner, run_id


def test_full_run_produces_issues_fixes_and_runbook():
    llm = scripted_llm()
    runner, run_id = start_run(llm)
    rows = list(runner.advance(run_id))
    result = runner.result(run_id)

    assert result.error is None
    assert runner.status(run_id) is RunStatus.FINISHED
    assert [issue.id for issue in result.issues] == ["ISSUE-1", "ISSUE-2"]
    assert result.issues[0].severity is Severity.CRITICAL
    assert result.issues[0].occurrences == 2  # counted by the pre-processor, not the LLM
    assert "connection pool exhausted" in result.issues[0].evidence_lines[0]
    assert [fix.issue_id for fix in result.remediations] == ["ISSUE-1", "ISSUE-2"]
    assert "- [ ] Stop the slow query" in result.runbook.markdown
    assert result.preprocess.total_lines == 4
    assert result.source_name == "orders.log"
    assert result.role is Role.GUEST
    assert result.finished_at is not None
    assert len(llm.calls) == 3  # exactly one LLM call per LLM agent
    assert rows, "progress rows must be reported while the graph runs"


def test_every_step_reports_running_and_then_done_in_pipeline_order():
    runner, run_id = start_run(scripted_llm())
    rows = [(row.agent, row.status) for row in runner.advance(run_id)]
    expected = []
    for step in ["preprocessor", *LLM_STEPS]:
        expected += [(step, AgentStatus.RUNNING), (step, AgentStatus.DONE)]
    assert rows[: len(expected)] == expected
    result = runner.result(run_id)
    done = {row.agent: row for row in result.trace if row.status is AgentStatus.DONE}
    for step in ["preprocessor", *LLM_STEPS]:
        assert done[step].input_summary
        assert done[step].output_summary
    assert result.total_duration_ms() == sum(row.duration_ms for row in result.trace)


def test_log_without_problems_needs_no_llm_call():
    llm = FakeLLM()  # any call would fail the test
    runner, run_id = start_run(llm, HEALTHY_LOG)
    list(runner.advance(run_id))
    result = runner.result(run_id)
    assert result.error is None
    assert result.issues == []
    assert result.remediations == []
    assert result.runbook is not None
    assert llm.calls == []


def test_llm_outage_gives_a_friendly_error_and_keeps_partial_results():
    llm = FakeLLM(LLMUnavailableError("The AI service did not respond. Please try again."))
    runner, run_id = start_run(llm)
    rows = list(runner.advance(run_id))
    result = runner.result(run_id)

    assert result.error == "The AI service did not respond. Please try again."
    assert result.preprocess is not None  # the pre-processor result is still available
    assert result.issues == []
    statuses = {row.agent: row.status for row in result.trace}
    assert statuses["preprocessor"] is AgentStatus.DONE
    assert statuses["classifier"] is AgentStatus.FAILED
    assert statuses["remediation"] is AgentStatus.SKIPPED
    assert statuses["cookbook"] is AgentStatus.SKIPPED
    assert (rows[-1].agent, rows[-1].status) != ("classifier", AgentStatus.RUNNING)
    assert len(llm.calls) == 1  # later agents did not call the LLM


def test_missing_llm_configuration_is_reported_in_plain_words():
    runner, run_id = start_run(None)
    list(runner.advance(run_id))
    result = runner.result(run_id)
    assert "not configured" in result.error
    assert result.preprocess is not None


def test_a_crash_inside_a_step_is_contained_and_not_shown_raw(monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("raw internal detail that users must not see")

    monkeypatch.setattr(graph_module, "classify_issues", broken)
    runner, run_id = start_run(scripted_llm())
    list(runner.advance(run_id))  # must not raise
    result = runner.result(run_id)
    assert result.error == GENERIC_FAILURE
    assert "raw internal detail" not in result.model_dump_json()


def test_an_interrupted_run_continues_where_it_stopped():
    llm = scripted_llm()
    runner, run_id = start_run(llm)
    stream = runner.advance(run_id)
    for row in stream:
        if (row.agent, row.status) == ("classifier", AgentStatus.DONE):
            break  # the caller stops listening (Streamlit does this on a click)
    stream.close()
    assert runner.status(run_id) is RunStatus.RUNNING

    list(runner.advance(run_id))
    result = runner.result(run_id)
    assert runner.status(run_id) is RunStatus.FINISHED
    assert result.error is None
    assert result.runbook is not None
    assert len(llm.calls) == 3  # finished steps were not repeated


def test_a_finished_run_does_nothing_when_advanced_again():
    runner, run_id = start_run(scripted_llm())
    list(runner.advance(run_id))
    assert list(runner.advance(run_id)) == []


def test_the_raw_log_is_dropped_from_the_state_after_preprocessing():
    runner, run_id = start_run(scripted_llm())
    list(runner.advance(run_id))
    saved_state = runner._graph.get_state(runner._config(run_id)).values
    assert saved_state["raw_log"] == ""


def test_forget_removes_everything_about_a_run():
    runner, run_id = start_run(scripted_llm())
    list(runner.advance(run_id))
    runner.forget(run_id)
    assert runner._graph.get_state(runner._config(run_id)).values == {}
    with pytest.raises(KeyError):
        runner.status(run_id)


def test_run_ids_are_unique():
    assert len({new_run_id() for _ in range(200)}) == 200
