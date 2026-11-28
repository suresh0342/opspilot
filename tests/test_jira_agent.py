"""Tests for the JIRA Agent: which issues get a ticket, labels and the issue type lookup."""

import json
from unittest.mock import Mock, call

import httpx
import pytest

from opspilot.agents.jira_agent import BASE_LABEL, TEST_LABEL, create_jira_tickets
from opspilot.audit import AuditAction, no_audit
from opspilot.integrations import http
from opspilot.models import ApprovalDecision, Issue, Role, Severity
from tests.factories import FAKE_ENV, make_issue, make_remediation, make_settings

# Every test in this file runs with HTTP mocked by respx: a request that matches
# no mocked route fails the test instead of reaching the network. Routes that a
# test sets up but never calls are allowed, because some tests check exactly that.
pytestmark = [pytest.mark.respx(assert_all_called=False), pytest.mark.usefixtures("respx_mock")]

BASE_URL = FAKE_ENV["JIRA_BASE_URL"]
ISSUE_URL = f"{BASE_URL}/rest/api/3/issue"
ISSUE_TYPES_URL = f"{BASE_URL}/rest/api/3/issue/createmeta/OPS/issuetypes"


@pytest.fixture(autouse=True)
def no_backoff(monkeypatch):
    """Make the pause before a retry zero seconds long, so the tests do not wait."""
    monkeypatch.setattr(http, "RETRY_BACKOFF_SECONDS", 0.0)


@pytest.fixture
def issue_types_route(respx_mock):
    """JIRA's "issue types of project OPS" endpoint. The project offers Task and Bug."""
    body = {"issueTypes": [{"name": "Task", "subtask": False}, {"name": "Bug", "subtask": False}]}
    return respx_mock.get(ISSUE_TYPES_URL).mock(return_value=httpx.Response(200, json=body))


@pytest.fixture
def create_route(respx_mock):
    """JIRA's "create issue" endpoint. It hands out the keys OPS-1, OPS-2, OPS-3 in order."""
    answers = [httpx.Response(201, json={"key": f"OPS-{number}"}) for number in (1, 2, 3)]
    return respx_mock.post(ISSUE_URL).mock(side_effect=answers)


def critical(number: int) -> Issue:
    return make_issue(id=f"ISSUE-{number}", title=f"Critical problem {number}")


def approve(*issue_ids: str) -> ApprovalDecision:
    return ApprovalDecision(approved_issue_ids=list(issue_ids))


def run_agent(
    issues,
    approval,
    *,
    remediations=(),
    role=Role.OPERATOR,
    settings=None,
    source_kind="upload",
    audit=no_audit,
):
    """Call the agent. By default: an operator, fully configured, an uploaded log, no fixes."""
    return create_jira_tickets(
        issues,
        list(remediations),
        approval,
        role=role,
        settings=settings or make_settings(),
        source_kind=source_kind,
        audit=audit,
    )


def sent_fields(route) -> list[dict]:
    """Return the ``fields`` of every ticket body a mocked route received, in order."""
    return [json.loads(request_call.request.content)["fields"] for request_call in route.calls]


# --- Which issues get a ticket --------------------------------------------------


def test_only_issues_that_are_critical_and_approved_get_a_ticket(issue_types_route, create_route):
    issues = [
        critical(1),
        critical(2),  # critical, but not approved
        make_issue(id="ISSUE-3", severity=Severity.HIGH),  # approved, but not critical
    ]
    approval = ApprovalDecision(
        approved_issue_ids=["ISSUE-1", "ISSUE-3", "ISSUE-99"],  # ISSUE-99 does not exist
        rejected_issue_ids=["ISSUE-2"],
    )

    tickets = run_agent(issues, approval)

    assert [(ticket.issue_id, ticket.key, ticket.dry_run) for ticket in tickets] == [
        ("ISSUE-1", "OPS-1", False)
    ]
    assert create_route.call_count == 1


def test_tickets_follow_the_order_of_the_issues(issue_types_route, create_route):
    issues = [critical(1), critical(2), critical(3)]

    tickets = run_agent(issues, approve("ISSUE-3", "ISSUE-1"))

    assert [ticket.issue_id for ticket in tickets] == ["ISSUE-1", "ISSUE-3"]
    summaries = [fields["summary"] for fields in sent_fields(create_route)]
    assert summaries == ["[CRITICAL] Critical problem 1", "[CRITICAL] Critical problem 3"]


def test_each_ticket_gets_the_remediation_of_its_own_issue(issue_types_route, create_route):
    remediations = [
        make_remediation(issue_id="ISSUE-2", root_cause_hypothesis="Cause of problem two."),
        make_remediation(issue_id="ISSUE-1", root_cause_hypothesis="Cause of problem one."),
    ]

    run_agent(
        [critical(1), critical(2), critical(3)],
        approve("ISSUE-1", "ISSUE-2", "ISSUE-3"),
        remediations=remediations,
    )

    descriptions = [json.dumps(fields["description"]) for fields in sent_fields(create_route)]
    assert len(descriptions) == 3
    assert "Cause of problem one." in descriptions[0]
    assert "Cause of problem two." in descriptions[1]
    assert "Root cause hypothesis" not in descriptions[2]  # ISSUE-3 has no remediation


def test_nothing_approved_means_no_tickets_and_no_calls(issue_types_route, create_route):
    assert run_agent([critical(1), critical(2)], approve()) == []
    assert issue_types_route.call_count == 0
    assert create_route.call_count == 0


def test_approving_only_non_critical_issues_means_no_tickets(issue_types_route, create_route):
    issues = [make_issue(id="ISSUE-1", severity=Severity.HIGH)]

    assert run_agent(issues, approve("ISSUE-1")) == []
    assert issue_types_route.call_count == 0
    assert create_route.call_count == 0


def test_an_issue_that_is_both_approved_and_rejected_gets_no_ticket(
    issue_types_route, create_route
):
    approval = ApprovalDecision(approved_issue_ids=["ISSUE-1"], rejected_issue_ids=["ISSUE-1"])

    assert run_agent([critical(1)], approval) == []
    assert create_route.call_count == 0


# --- Labels -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source_kind", "labels"),
    [("sample", [BASE_LABEL, TEST_LABEL]), ("upload", [BASE_LABEL])],
)
def test_tickets_from_sample_logs_get_the_test_label(
    issue_types_route, create_route, source_kind, labels
):
    run_agent([critical(1)], approve("ISSUE-1"), source_kind=source_kind)

    assert sent_fields(create_route)[0]["labels"] == labels


def test_labels_have_no_spaces():
    assert (BASE_LABEL, TEST_LABEL) == ("opspilot", "opspilot-test")


# --- Issue type lookup --------------------------------------------------------------


def test_issue_types_are_fetched_once_for_the_whole_batch(issue_types_route, create_route):
    tickets = run_agent([critical(1), critical(2)], approve("ISSUE-1", "ISSUE-2"))

    assert issue_types_route.call_count == 1
    assert create_route.call_count == 2
    assert [ticket.key for ticket in tickets] == ["OPS-1", "OPS-2"]
    # The project offers "Bug", so every ticket is a Bug.
    assert [fields["issuetype"] for fields in sent_fields(create_route)] == [{"name": "Bug"}] * 2


def test_failed_issue_type_lookup_falls_back_to_task(issue_types_route, create_route):
    issue_types_route.mock(return_value=httpx.Response(404, json={"errorMessages": ["None"]}))

    tickets = run_agent([critical(1)], approve("ISSUE-1"))

    assert [ticket.dry_run for ticket in tickets] == [False]  # the ticket is still created
    assert sent_fields(create_route)[0]["issuetype"] == {"name": "Task"}


def test_unreachable_issue_type_lookup_falls_back_to_task(issue_types_route, create_route):
    issue_types_route.mock(side_effect=httpx.ConnectError("refused"))

    run_agent([critical(1)], approve("ISSUE-1"))

    assert sent_fields(create_route)[0]["issuetype"] == {"name": "Task"}


# --- Dry runs and audit -------------------------------------------------------------


def test_guest_batch_makes_no_calls_and_every_ticket_is_a_dry_run(issue_types_route, create_route):
    audit = Mock()
    settings = make_settings()
    assert settings.jira_configured

    tickets = run_agent(
        [critical(1), critical(2)],
        approve("ISSUE-1", "ISSUE-2"),
        role=Role.GUEST,
        settings=settings,
        source_kind="sample",
        audit=audit,
    )

    assert issue_types_route.call_count == 0
    assert create_route.call_count == 0
    assert [ticket.issue_id for ticket in tickets] == ["ISSUE-1", "ISSUE-2"]
    assert all(ticket.dry_run and ticket.key is None for ticket in tickets)
    # The dry-run payload still shows what an operator would send.
    assert all(ticket.payload["fields"]["issuetype"] == {"name": "Task"} for ticket in tickets)
    assert all(ticket.payload["fields"]["labels"] == [BASE_LABEL, TEST_LABEL] for ticket in tickets)
    audit.assert_not_called()


def test_operator_without_jira_configuration_gets_dry_runs_without_calls(
    issue_types_route, create_route
):
    settings = make_settings(JIRA_API_TOKEN=None)

    tickets = run_agent([critical(1)], approve("ISSUE-1"), settings=settings)

    assert [ticket.dry_run for ticket in tickets] == [True]
    assert issue_types_route.call_count == 0
    assert create_route.call_count == 0


def test_every_created_ticket_is_audited(issue_types_route, create_route):
    audit = Mock()

    run_agent([critical(1), critical(2)], approve("ISSUE-1", "ISSUE-2"), audit=audit)

    assert audit.call_args_list == [
        call("operator", AuditAction.JIRA_TICKET_CREATED, "OPS-1"),
        call("operator", AuditAction.JIRA_TICKET_CREATED, "OPS-2"),
    ]


def test_one_failed_ticket_does_not_stop_the_others(issue_types_route, create_route):
    answers = [httpx.Response(403, text="Forbidden"), httpx.Response(201, json={"key": "OPS-7"})]
    create_route.mock(side_effect=answers)
    audit = Mock()

    tickets = run_agent([critical(1), critical(2)], approve("ISSUE-1", "ISSUE-2"), audit=audit)

    assert [(ticket.issue_id, ticket.dry_run, ticket.key) for ticket in tickets] == [
        ("ISSUE-1", True, None),
        ("ISSUE-2", False, "OPS-7"),
    ]
    audit.assert_called_once_with("operator", AuditAction.JIRA_TICKET_CREATED, "OPS-7")
