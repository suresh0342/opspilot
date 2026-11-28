"""End-to-end tests of the pipeline graph with a fake LLM and mocked HTTP (no network)."""

import json

import httpx
import pytest
import respx

from opspilot import graph as graph_module
from opspilot.audit import AuditAction
from opspilot.errors import LLMUnavailableError
from opspilot.graph import (
    GENERIC_FAILURE,
    SKIPPED_AFTER_FAILURE,
    UNRECOGNISED_LOG,
    PipelineDeps,
)
from opspilot.models import AgentStatus, AgentTrace, ApprovalDecision, Role, Severity
from opspilot.pipeline import PipelineRunner, RunStatus, complete_trace, new_run_id
from opspilot.preprocessor import preprocess_log
from opspilot.state import PIPELINE_STEPS
from tests.factories import FAKE_ENV, make_settings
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
ALL_STEPS = [step.key for step in PIPELINE_STEPS]
JIRA_BASE = FAKE_ENV["JIRA_BASE_URL"]
SLACK_URL = FAKE_ENV["SLACK_WEBHOOK_URL"]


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


class AuditRecorder:
    """Collects audit entries instead of writing them to a database."""

    def __init__(self) -> None:
        self.entries: list[tuple[str, str, str]] = []

    def __call__(self, actor_role: str, action: AuditAction, target: str) -> None:
        self.entries.append((actor_role, action.value, target))

    def actions(self) -> list[str]:
        return [action for _, action, _ in self.entries]


def start_run(
    llm,
    log: str = LOG_WITH_PROBLEMS,
    *,
    role: Role = Role.GUEST,
    audit: AuditRecorder | None = None,
    settings=None,
) -> tuple[PipelineRunner, str]:
    deps = PipelineDeps(
        settings=settings or make_settings(), llm=llm, audit=audit or AuditRecorder()
    )
    runner = PipelineRunner(deps)
    run_id = new_run_id()
    runner.begin(run_id, raw_log=log, source_name="orders.log", source_kind="upload", role=role)
    return runner, run_id


def run_to_end(runner: PipelineRunner, run_id: str, approve: list[str] | None = None):
    """Run until finished, approving the given issue IDs at the gate. Returns all rows."""
    rows = list(runner.advance(run_id))
    if runner.status(run_id) is RunStatus.AWAITING_APPROVAL:
        runner.decide(run_id, ApprovalDecision(approved_issue_ids=approve or []))
        rows += list(runner.advance(run_id))
    return rows


# --- the full path with a critical issue ----------------------------------------


def test_run_pauses_at_the_approval_gate_when_an_issue_is_critical():
    llm = scripted_llm()
    runner, run_id = start_run(llm)
    rows = list(runner.advance(run_id))

    assert runner.status(run_id) is RunStatus.AWAITING_APPROVAL
    assert runner.pending_approval(run_id) == ["ISSUE-1"]  # only the critical issue
    assert (rows[-1].agent, rows[-1].status) == ("approval", AgentStatus.AWAITING_APPROVAL)
    waiting = runner.result(run_id)
    assert waiting.jira_tickets == []  # nothing happens before the decision
    assert waiting.slack is None
    assert waiting.finished_at is None
    assert waiting.trace[-1].status is AgentStatus.AWAITING_APPROVAL
    assert [issue.id for issue in waiting.issues] == ["ISSUE-1", "ISSUE-2"]
    assert waiting.runbook is not None  # steps 0 to 3 are complete and visible


def test_advancing_a_waiting_run_without_a_decision_does_nothing():
    runner, run_id = start_run(scripted_llm())
    list(runner.advance(run_id))
    assert list(runner.advance(run_id)) == []
    assert runner.status(run_id) is RunStatus.AWAITING_APPROVAL


def test_approved_run_finishes_with_dry_run_ticket_and_slack_message_for_a_guest():
    llm = scripted_llm()
    runner, run_id = start_run(llm)
    rows = run_to_end(runner, run_id, approve=["ISSUE-1"])
    result = runner.result(run_id)

    assert result.error is None
    assert runner.status(run_id) is RunStatus.FINISHED
    assert result.finished_at is not None
    assert result.issues[0].severity is Severity.CRITICAL
    assert result.issues[0].occurrences == 2  # counted by the pre-processor, not the LLM
    assert "connection pool exhausted" in result.issues[0].evidence_lines[0]
    assert [fix.issue_id for fix in result.remediations] == ["ISSUE-1", "ISSUE-2"]
    assert "- [ ] Stop the slow query" in result.runbook.markdown
    assert result.approval == ApprovalDecision(approved_issue_ids=["ISSUE-1"])
    assert [(ticket.issue_id, ticket.dry_run, ticket.key) for ticket in result.jira_tickets] == [
        ("ISSUE-1", True, None)
    ]
    assert result.jira_tickets[0].payload["fields"]["project"] == {"key": "OPS"}
    assert result.slack.dry_run is True
    assert result.slack.payload["blocks"]
    assert len(llm.calls) == 3  # exactly one LLM call per LLM agent
    # Every step ran, in pipeline order, and each has a final "done" row.
    assert [row.agent for row in result.trace] == ALL_STEPS
    assert {row.status for row in result.trace} == {AgentStatus.DONE}
    assert rows, "progress rows must be reported while the graph runs"


def test_every_step_reports_running_and_then_done_in_pipeline_order():
    runner, run_id = start_run(scripted_llm())
    rows = [(row.agent, row.status) for row in run_to_end(runner, run_id, approve=["ISSUE-1"])]
    expected = []
    for step in ALL_STEPS:
        first = AgentStatus.AWAITING_APPROVAL if step == "approval" else AgentStatus.RUNNING
        expected += [(step, first), (step, AgentStatus.DONE)]
    # The approval step announces "waiting" again when the run is resumed.
    without_repeat = [row for index, row in enumerate(rows) if index == 0 or row != rows[index - 1]]
    assert without_repeat == expected
    result = runner.result(run_id)
    for row in result.trace:
        assert row.output_summary, row.agent
    assert result.total_duration_ms() == sum(row.duration_ms for row in result.trace)


def test_rejecting_everything_creates_no_ticket_but_still_notifies():
    runner, run_id = start_run(scripted_llm())
    run_to_end(runner, run_id, approve=[])
    result = runner.result(run_id)
    assert result.approval == ApprovalDecision(rejected_issue_ids=["ISSUE-1"])
    assert result.jira_tickets == []
    assert result.slack is not None
    summaries = {row.agent: row.output_summary for row in result.trace}
    assert summaries["approval"] == "0 approved, 1 rejected"
    assert "no critical issue was approved" in summaries["jira"]


def test_only_critical_issues_of_this_run_can_be_approved():
    runner, run_id = start_run(scripted_llm())
    run_to_end(runner, run_id, approve=["ISSUE-2", "ISSUE-99", "ISSUE-1"])
    result = runner.result(run_id)
    # ISSUE-2 is low severity and ISSUE-99 does not exist: both are ignored.
    assert result.approval.approved_issue_ids == ["ISSUE-1"]
    assert [ticket.issue_id for ticket in result.jira_tickets] == ["ISSUE-1"]


@pytest.mark.parametrize("answer", [None, "approve everything", 42, {"approved_issue_ids": 7}])
def test_an_unusable_approval_answer_approves_nothing(answer):
    decision = graph_module._read_decision(answer, ["ISSUE-1", "ISSUE-3"])
    assert decision == ApprovalDecision(rejected_issue_ids=["ISSUE-1", "ISSUE-3"])


# --- the path without critical issues ---------------------------------------------


def test_without_critical_issues_approval_and_jira_are_skipped():
    runner, run_id = start_run(scripted_llm(first_severity="high"))
    rows = list(runner.advance(run_id))
    result = runner.result(run_id)

    assert runner.status(run_id) is RunStatus.FINISHED  # it never paused
    assert all(row.agent not in ("approval", "jira") for row in rows)
    statuses = {row.agent: row.status for row in result.trace}
    assert statuses["approval"] is AgentStatus.SKIPPED
    assert statuses["jira"] is AgentStatus.SKIPPED
    assert statuses["notifier"] is AgentStatus.DONE
    assert result.approval is None
    assert result.jira_tickets == []
    assert result.slack is not None


def test_log_without_problems_needs_no_llm_call():
    llm = FakeLLM()  # any call would fail the test
    runner, run_id = start_run(llm, HEALTHY_LOG)
    list(runner.advance(run_id))
    result = runner.result(run_id)
    assert result.error is None
    assert runner.status(run_id) is RunStatus.FINISHED
    assert result.issues == []
    assert result.remediations == []
    assert result.runbook is not None
    assert result.slack is not None
    assert llm.calls == []


# --- logs in a format the pre-processor does not understand -------------------------


@pytest.mark.parametrize(
    "log",
    [
        "backup started\ncopying 12 files\nall done",  # unfamiliar format, no error words
        "\tat com.example.Main.run(Main.java:1)",  # nothing but a piece of a stack trace
    ],
)
def test_an_unreadable_log_stops_with_an_explanation_instead_of_an_all_clear(log):
    llm = FakeLLM()  # any call would fail the test
    runner, run_id = start_run(llm, log, settings=make_settings())
    rows = list(runner.advance(run_id))
    result = runner.result(run_id)

    assert runner.status(run_id) is RunStatus.FINISHED
    assert result.error == UNRECOGNISED_LOG
    assert rows[-1].agent == "notifier"  # the run still went through the graph to its end
    statuses = {row.agent: row.status for row in result.trace}
    assert statuses.pop("preprocessor") is AgentStatus.FAILED
    assert set(statuses.values()) == {AgentStatus.SKIPPED}
    assert list(statuses) == ALL_STEPS[1:]  # every later step is listed as skipped
    # No "no issues found" runbook and no all-clear message for Slack.
    assert result.runbook is None
    assert result.slack is None


def test_an_unfamiliar_log_with_error_words_is_analysed_and_carries_a_note():
    log = "\n".join(
        [
            "Nov 24 08:00:01 host-1 app[77]: connection to db failed, retrying",
            "Nov 24 08:00:02 host-1 app[77]: request served",
            "Nov 24 08:00:03 host-1 app[77]: request served",
            "Nov 24 08:00:04 host-1 app[77]: request served",
        ]
    )
    classifier_answer = {
        "issues": [
            {
                "title": "Database connection failed",
                "category": "connectivity",
                "severity": "high",
                "affected_service": "app",
                "summary": "The application could not reach its database.",
                "group_ids": ["G1"],
            }
        ]
    }
    remediation_answer = {
        "remediations": [
            {
                "issue_id": "ISSUE-1",
                "root_cause_hypothesis": "The database was restarting.",
                "fix_steps": ["Check the database"],
                "rationale": "A running database accepts connections.",
                "confidence": 0.6,
            }
        ]
    }
    runbook_answer = {
        "title": "Runbook",
        "overview": "The database was unreachable.",
        "sections": [{"heading": "Check", "steps": ["Check the database"]}],
    }
    runner, run_id = start_run(FakeLLM(classifier_answer, remediation_answer, runbook_answer), log)
    list(runner.advance(run_id))
    result = runner.result(run_id)

    assert result.error is None
    assert [issue.title for issue in result.issues] == ["Database connection failed"]
    assert "does not recognise the format of 3 of 4 lines" in result.preprocess.notes[0]


# --- roles: real calls only for operators -------------------------------------------


@respx.mock
def test_operator_run_creates_a_real_ticket_and_posts_to_slack():
    issue_types = respx.get(f"{JIRA_BASE}/rest/api/3/issue/createmeta/OPS/issuetypes").mock(
        return_value=httpx.Response(
            200, json={"issueTypes": [{"id": "1", "name": "Task", "subtask": False}]}
        )
    )
    create = respx.post(f"{JIRA_BASE}/rest/api/3/issue").mock(
        return_value=httpx.Response(201, json={"id": "10001", "key": "OPS-7", "self": "x"})
    )
    slack = respx.post(SLACK_URL).mock(return_value=httpx.Response(200, text="ok"))
    audit = AuditRecorder()
    runner, run_id = start_run(scripted_llm(), role=Role.OPERATOR, audit=audit)
    run_to_end(runner, run_id, approve=["ISSUE-1"])
    result = runner.result(run_id)

    assert (issue_types.call_count, create.call_count, slack.call_count) == (1, 1, 1)
    ticket = result.jira_tickets[0]
    assert (ticket.dry_run, ticket.key) == (False, "OPS-7")
    assert ticket.url == f"{JIRA_BASE}/browse/OPS-7"
    assert result.slack.dry_run is False
    # The Slack message that was sent links the ticket that was just created.
    sent = json.loads(slack.calls.last.request.content)
    assert "OPS-7" in json.dumps(sent)
    # Every real action is in the audit log, with the run and issue as target.
    assert audit.entries == [
        ("operator", "ticket_approved", f"{run_id}/ISSUE-1"),
        ("operator", "jira_ticket_created", "OPS-7"),
        ("operator", "slack_post", "#ops-alerts"),
    ]


@respx.mock
def test_operator_rejection_is_audited_and_calls_no_jira():
    create = respx.post(f"{JIRA_BASE}/rest/api/3/issue").mock(return_value=httpx.Response(201))
    slack = respx.post(SLACK_URL).mock(return_value=httpx.Response(200, text="ok"))
    audit = AuditRecorder()
    runner, run_id = start_run(scripted_llm(), role=Role.OPERATOR, audit=audit)
    run_to_end(runner, run_id, approve=[])
    assert create.call_count == 0
    assert slack.call_count == 1
    assert audit.actions() == ["ticket_rejected", "slack_post"]


@respx.mock
def test_guest_run_never_calls_slack_or_jira_even_when_both_are_configured():
    # No routes are registered: any HTTP call at all would raise inside respx.
    audit = AuditRecorder()
    runner, run_id = start_run(scripted_llm(), role=Role.GUEST, audit=audit)
    run_to_end(runner, run_id, approve=["ISSUE-1"])
    result = runner.result(run_id)

    assert respx.calls.call_count == 0
    assert result.error is None
    assert all(ticket.dry_run for ticket in result.jira_tickets)
    assert result.slack.dry_run is True
    assert "guest" in result.slack.note.lower()
    assert audit.entries == []  # a guest's simulated approval is not an audit event


@respx.mock
def test_failing_slack_and_jira_fall_back_to_dry_run_without_breaking_the_run():
    respx.get(f"{JIRA_BASE}/rest/api/3/issue/createmeta/OPS/issuetypes").mock(
        return_value=httpx.Response(503)
    )
    respx.post(f"{JIRA_BASE}/rest/api/3/issue").mock(side_effect=httpx.ConnectError("down"))
    respx.post(SLACK_URL).mock(return_value=httpx.Response(500, text="error"))
    runner, run_id = start_run(scripted_llm(), role=Role.OPERATOR)
    run_to_end(runner, run_id, approve=["ISSUE-1"])
    result = runner.result(run_id)

    assert result.error is None  # the run itself is fine
    assert result.jira_tickets[0].dry_run is True
    assert result.slack.dry_run is True
    assert {row.status for row in result.trace} == {AgentStatus.DONE}


def test_unknown_role_in_the_state_is_treated_as_guest():
    assert graph_module._role({"role": "administrator"}) is Role.GUEST
    assert graph_module._role({}) is Role.GUEST
    assert graph_module._role({"role": "operator"}) is Role.OPERATOR


# --- failures ---------------------------------------------------------------------------


def test_llm_outage_gives_a_friendly_error_and_keeps_partial_results():
    llm = FakeLLM(LLMUnavailableError("The AI service did not respond. Please try again."))
    runner, run_id = start_run(llm)
    list(runner.advance(run_id))
    result = runner.result(run_id)

    assert runner.status(run_id) is RunStatus.FINISHED
    assert result.error == "The AI service did not respond. Please try again."
    assert result.preprocess is not None  # the pre-processor result is still available
    assert result.issues == []
    statuses = {row.agent: row.status for row in result.trace}
    assert statuses["preprocessor"] is AgentStatus.DONE
    assert statuses["classifier"] is AgentStatus.FAILED
    for later_step in ("remediation", "cookbook", "approval", "jira", "notifier"):
        assert statuses[later_step] is AgentStatus.SKIPPED
    # The approval gate and the JIRA Agent were not reached because of the failure.
    # The trace must not claim that no critical issues were found.
    reasons = {row.agent: row.output_summary for row in result.trace}
    assert reasons["approval"] == reasons["jira"] == SKIPPED_AFTER_FAILURE
    assert result.slack is None  # nothing is sent about a failed run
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


def test_complete_trace_explains_every_step_that_has_no_row():
    done = [AgentTrace(agent="preprocessor", status=AgentStatus.DONE)]

    after_failure = complete_trace(done, has_critical=False, failed=True)
    assert [row.agent for row in after_failure] == ALL_STEPS
    assert {row.output_summary for row in after_failure[1:]} == {SKIPPED_AFTER_FAILURE}

    # A run that is still going: only the steps that exist for critical issues are explained.
    in_progress = complete_trace(done, has_critical=False)
    assert [row.agent for row in in_progress] == ["preprocessor", "approval", "jira"]
    assert "no critical issues" in in_progress[1].output_summary
    assert [row.agent for row in complete_trace(done, has_critical=True)] == ["preprocessor"]


# --- running without a human (command line and scripts) -----------------------------------


@pytest.mark.parametrize(("approve_all", "tickets"), [(True, 1), (False, 0)])
def test_unattended_run_decides_at_the_gate_by_rule_and_finishes(approve_all, tickets):
    runner, run_id = start_run(scripted_llm())
    rows = list(runner.advance_unattended(run_id, approve_all=approve_all))
    result = runner.result(run_id)

    assert runner.status(run_id) is RunStatus.FINISHED
    assert rows[-1].agent == "notifier"
    assert len(result.jira_tickets) == tickets
    assert result.approval.approved_issue_ids == (["ISSUE-1"] if approve_all else [])
    assert all(ticket.dry_run for ticket in result.jira_tickets)  # the run was made as a guest


def test_unattended_run_without_critical_issues_never_stops_at_the_gate():
    runner, run_id = start_run(scripted_llm(first_severity="high"))
    list(runner.advance_unattended(run_id))
    assert runner.status(run_id) is RunStatus.FINISHED
    assert runner.result(run_id).approval is None


# --- interruptions and memory -------------------------------------------------------------


def test_an_interrupted_run_continues_where_it_stopped():
    llm = scripted_llm()
    runner, run_id = start_run(llm)
    stream = runner.advance(run_id)
    for row in stream:
        if (row.agent, row.status) == ("classifier", AgentStatus.DONE):
            break  # the caller stops listening (Streamlit does this on a click)
    stream.close()
    assert runner.status(run_id) is RunStatus.RUNNING

    run_to_end(runner, run_id, approve=["ISSUE-1"])
    result = runner.result(run_id)
    assert runner.status(run_id) is RunStatus.FINISHED
    assert result.error is None
    assert result.slack is not None
    assert len(llm.calls) == 3  # finished steps were not repeated


def test_a_finished_run_does_nothing_when_advanced_or_decided_again():
    runner, run_id = start_run(scripted_llm())
    run_to_end(runner, run_id, approve=["ISSUE-1"])
    runner.decide(run_id, ApprovalDecision(approved_issue_ids=["ISSUE-1"]))
    assert list(runner.advance(run_id)) == []
    assert runner.status(run_id) is RunStatus.FINISHED
    assert len(runner.result(run_id).jira_tickets) == 1  # no second ticket


def test_the_raw_log_is_dropped_from_the_state_after_preprocessing():
    runner, run_id = start_run(scripted_llm())
    list(runner.advance(run_id))
    saved_state = runner._graph.get_state(runner._config(run_id)).values
    assert saved_state["raw_log"] == ""


def test_forget_removes_everything_about_a_run():
    runner, run_id = start_run(scripted_llm())
    run_to_end(runner, run_id)
    runner.forget(run_id)
    assert runner._graph.get_state(runner._config(run_id)).values == {}
    with pytest.raises(KeyError):
        runner.status(run_id)


def test_run_ids_are_unique():
    assert len({new_run_id() for _ in range(200)}) == 200


# --- masking ---------------------------------------------------------------------


def test_the_pre_processor_step_reports_how_many_values_were_masked():
    log = (
        LOG_WITH_PROBLEMS
        + "\n2026-11-24T02:14:11.113Z INFO [orders-api] "
        + "jane.doe@example.com signed in from 203.0.113.9"
    )
    runner, run_id = start_run(scripted_llm(), log)
    run_to_end(runner, run_id, approve=["ISSUE-1"])

    result = runner.result(run_id)

    assert result.trace[0].output_summary == (
        "5 lines read, 3 errors and warnings in 2 groups, 2 sensitive values masked"
    )
    assert result.preprocess.masked_counts == {"email addresses": 1, "IP addresses": 1}
