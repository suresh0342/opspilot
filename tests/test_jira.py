"""Tests for the JIRA client: ticket body, role enforcement, dry runs, priority fallback."""

import base64
import json
from unittest.mock import Mock

import httpx
import pytest

from opspilot.audit import AuditAction, no_audit
from opspilot.errors import ExternalCallError
from opspilot.integrations import http, jira
from opspilot.integrations.jira import (
    DESCRIPTION_FOOTER,
    MAX_SUMMARY_LENGTH,
    PRIORITY_BY_SEVERITY,
    UNKNOWN_PROJECT_KEY,
    build_description_adf,
    build_issue_payload,
    check_connection,
    choose_issue_type,
    create_ticket,
    fetch_issue_type_names,
)
from opspilot.models import JiraTicket, Role, Severity
from tests.factories import FAKE_ENV, make_issue, make_remediation, make_settings

# Every test in this file runs with HTTP mocked by respx: a request that matches
# no mocked route fails the test instead of reaching the network. Routes that a
# test sets up but never calls are allowed, because some tests check exactly that.
pytestmark = [pytest.mark.respx(assert_all_called=False), pytest.mark.usefixtures("respx_mock")]

BASE_URL = FAKE_ENV["JIRA_BASE_URL"]
ISSUE_URL = f"{BASE_URL}/rest/api/3/issue"
ISSUE_TYPES_URL = f"{BASE_URL}/rest/api/3/issue/createmeta/OPS/issuetypes"
MYSELF_URL = f"{BASE_URL}/rest/api/3/myself"

CREATED = {"id": "10001", "key": "OPS-12", "self": f"{BASE_URL}/rest/api/3/issue/10001"}
ISSUE_TYPES = {
    "issueTypes": [
        {"id": "10008", "name": "Task", "subtask": False},
        {"id": "10009", "name": "Sub-task", "subtask": True},
        {"id": "10010", "name": "Story", "subtask": False},
    ]
}
PRIORITY_REJECTED = {
    "errorMessages": [],
    "errors": {"priority": "Field 'priority' cannot be set. It is not on the appropriate screen."},
}
LABEL_REJECTED = {"errorMessages": [], "errors": {"labels": "The label 'a b' contains spaces."}}

# The node types the description is allowed to use (all part of the ADF specification).
ADF_NODE_TYPES = {
    "doc",
    "paragraph",
    "heading",
    "bulletList",
    "orderedList",
    "listItem",
    "codeBlock",
    "text",
}


@pytest.fixture
def create_route(respx_mock):
    """JIRA's "create issue" endpoint. It creates OPS-12 unless a test changes its answer."""
    return respx_mock.post(ISSUE_URL).mock(return_value=httpx.Response(201, json=CREATED))


@pytest.fixture
def issue_types_route(respx_mock):
    """JIRA's "issue types of project OPS" endpoint."""
    return respx_mock.get(ISSUE_TYPES_URL).mock(return_value=httpx.Response(200, json=ISSUE_TYPES))


@pytest.fixture
def audit():
    """A stand-in for the audit function that remembers how it was called."""
    return Mock()


def create(role=Role.OPERATOR, settings=None, audit=no_audit) -> JiraTicket:
    """Call create_ticket for the standard test issue."""
    return create_ticket(
        make_issue(),
        make_remediation(),
        role=role,
        settings=settings or make_settings(),
        issue_type="Task",
        labels=["opspilot"],
        audit=audit,
    )


def basic_auth_header() -> str:
    """The Authorization header for the fake JIRA email and API token."""
    credentials = f"{FAKE_ENV['JIRA_EMAIL']}:{FAKE_ENV['JIRA_API_TOKEN']}"
    return "Basic " + base64.b64encode(credentials.encode()).decode()


def assert_no_credentials(text: str) -> None:
    assert FAKE_ENV["JIRA_API_TOKEN"] not in text
    assert FAKE_ENV["JIRA_EMAIL"] not in text


def sent_bodies(route) -> list[dict]:
    """Return the JSON body of every request a mocked route received, in order."""
    return [json.loads(call.request.content) for call in route.calls]


def walk(node: dict):
    """Yield an ADF node and every node below it."""
    yield node
    for child in node.get("content", []):
        yield from walk(child)


def nodes_of_type(document: dict, node_type: str) -> list[dict]:
    return [node for node in walk(document) if node["type"] == node_type]


def all_text(node: dict) -> str:
    """Return the text of every text node below ``node``, joined together."""
    return "".join(text_node["text"] for text_node in nodes_of_type(node, "text"))


# --- choose_issue_type and fetch_issue_type_names -----------------------------


@pytest.mark.parametrize(
    ("names", "expected"),
    [
        (["Task", "Bug", "Story"], "Bug"),  # Bug wins, wherever it is in the list
        (["Epic", "Task", "Story"], "Task"),
        (["Incident", "Story"], "Incident"),  # neither exists: the project's first type
        ([], "Task"),
    ],
)
def test_choose_issue_type(names, expected):
    assert choose_issue_type(names) == expected


def test_issue_type_names_are_fetched_without_subtasks(issue_types_route):
    assert fetch_issue_type_names(make_settings()) == ["Task", "Story"]
    assert issue_types_route.call_count == 1
    request = issue_types_route.calls.last.request
    assert request.headers["Authorization"] == basic_auth_header()
    assert request.headers["Accept"] == "application/json"
    assert request.headers["Content-Type"] == "application/json"


@pytest.mark.parametrize(
    "answer",
    [
        {"return_value": httpx.Response(404, json={"errorMessages": ["No project"]})},
        {"return_value": httpx.Response(401, text="Unauthorized")},
        {"return_value": httpx.Response(200, text="<html>Sign in</html>")},
        {"return_value": httpx.Response(200, json={"issueTypes": "none"})},
        {"side_effect": httpx.ConnectError("connection refused")},
    ],
)
def test_failed_issue_type_lookup_raises_a_friendly_error(issue_types_route, answer):
    issue_types_route.mock(**answer)

    with pytest.raises(ExternalCallError) as raised:
        fetch_issue_type_names(make_settings())

    assert_no_credentials(raised.value.user_message)


def test_issue_type_lookup_without_configuration_makes_no_call(issue_types_route):
    with pytest.raises(ExternalCallError, match="not configured"):
        fetch_issue_type_names(make_settings(JIRA_PROJECT_KEY=None))

    assert issue_types_route.call_count == 0


# --- The description (Atlassian Document Format) ------------------------------


def test_description_is_an_adf_document_that_starts_with_the_summary():
    issue = make_issue()

    document = build_description_adf(issue, make_remediation())

    assert document["version"] == 1
    assert document["type"] == "doc"
    assert document["content"][0] == {
        "type": "paragraph",
        "content": [{"type": "text", "text": issue.summary}],
    }
    assert all_text(document["content"][-1]) == DESCRIPTION_FOOTER


def test_description_with_a_remediation_has_every_section():
    issue = make_issue(evidence_lines=["first log line", "second log line"])
    remediation = make_remediation(confidence=0.8)

    document = build_description_adf(issue, remediation)

    headings = [all_text(heading) for heading in nodes_of_type(document, "heading")]
    assert headings == ["Evidence", "Root cause hypothesis", "Fix steps", "Rationale"]
    text = all_text(document)
    assert "Severity: critical" in text
    assert "Category: resource exhaustion" in text
    assert "Affected service: orders-api" in text
    assert "Occurrences: 14" in text
    assert "First seen: 2026-11-20T02:14:07Z" in text
    assert "Last seen: 2026-11-20T02:31:55Z" in text
    assert f"{remediation.root_cause_hypothesis} (confidence: 80%)" in text
    assert remediation.rationale in text

    # The evidence is one code block: plain text, one log line per line, no marks.
    (code_block,) = nodes_of_type(document, "codeBlock")
    assert code_block["content"] == [{"type": "text", "text": "first log line\nsecond log line"}]

    # The fix steps are an ordered list. Every list item wraps a paragraph.
    (ordered_list,) = nodes_of_type(document, "orderedList")
    assert [all_text(item) for item in ordered_list["content"]] == remediation.fix_steps
    for item in nodes_of_type(document, "listItem"):
        assert item["content"]
        assert all(child["type"] == "paragraph" for child in item["content"])


def test_description_without_a_remediation_leaves_the_fix_sections_out():
    document = build_description_adf(make_issue(), None)

    headings = [all_text(heading) for heading in nodes_of_type(document, "heading")]
    assert headings == ["Evidence"]
    assert nodes_of_type(document, "orderedList") == []
    assert all_text(document["content"][-1]) == DESCRIPTION_FOOTER


def test_unknown_or_empty_values_are_left_out_of_the_description():
    # model_copy skips validation, so empty text can be forced in here.
    issue = make_issue(first_seen=None).model_copy(
        update={"last_seen": "", "evidence_lines": [], "summary": ""}
    )

    document = build_description_adf(issue, None)

    text = all_text(document)
    assert "First seen" not in text
    assert "Last seen" not in text
    assert nodes_of_type(document, "heading") == []  # no "Evidence" heading without evidence
    assert nodes_of_type(document, "codeBlock") == []
    assert all(node["text"] for node in nodes_of_type(document, "text"))


@pytest.mark.parametrize("remediation", [None, make_remediation()], ids=["no fix", "with fix"])
def test_description_follows_the_adf_rules(remediation):
    document = build_description_adf(make_issue(), remediation)

    for node in walk(document):
        assert node["type"] in ADF_NODE_TYPES
        if node["type"] == "text":
            assert node["text"] != ""  # JIRA rejects empty text nodes
            assert "content" not in node
        if node["type"] == "heading":
            assert 1 <= node["attrs"]["level"] <= 6
        if node["type"] in ("bulletList", "orderedList"):
            assert node["content"]
            assert all(child["type"] == "listItem" for child in node["content"])
        if node["type"] == "codeBlock":
            assert all(
                child["type"] == "text" and "marks" not in child for child in node["content"]
            )


# --- The request body -----------------------------------------------------------


def test_payload_has_the_fields_jira_needs():
    issue, remediation = make_issue(), make_remediation()

    payload = build_issue_payload(
        issue, remediation, project_key="OPS", issue_type="Bug", labels=["opspilot"]
    )

    assert payload == {
        "fields": {
            "project": {"key": "OPS"},
            "summary": "[CRITICAL] Database connection pool exhausted",
            "description": build_description_adf(issue, remediation),
            "issuetype": {"name": "Bug"},
            "labels": ["opspilot"],
            "priority": {"name": "Highest"},
        }
    }


@pytest.mark.parametrize(("severity", "priority"), list(PRIORITY_BY_SEVERITY.items()))
def test_priority_and_summary_follow_the_severity(severity, priority):
    issue = make_issue(severity=severity)

    fields = build_issue_payload(
        issue, None, project_key="OPS", issue_type="Task", labels=["opspilot"]
    )["fields"]

    assert fields["priority"] == {"name": priority}
    assert fields["summary"].startswith(f"[{severity.value.upper()}] ")


def test_every_severity_has_a_priority():
    assert set(PRIORITY_BY_SEVERITY) == set(Severity)


def test_payload_without_priority():
    fields = build_issue_payload(
        make_issue(),
        None,
        project_key="OPS",
        issue_type="Task",
        labels=["opspilot"],
        include_priority=False,
    )["fields"]

    assert "priority" not in fields


def test_summary_is_a_single_line_of_at_most_255_characters():
    # model_copy skips validation, so an over-long title with a line break can be forced in.
    issue = make_issue().model_copy(update={"title": "pool exhausted\nline two " + "x" * 400})

    summary = build_issue_payload(
        issue, None, project_key="OPS", issue_type="Task", labels=["opspilot"]
    )["fields"]["summary"]

    assert summary.startswith("[CRITICAL] pool exhausted line two xxx")
    assert "\n" not in summary
    assert len(summary) == MAX_SUMMARY_LENGTH == 255


# --- create_ticket: the real call -----------------------------------------------


def test_operator_creates_a_ticket_and_it_is_audited(create_route, audit):
    ticket = create(audit=audit)

    assert ticket.dry_run is False
    assert ticket.issue_id == "ISSUE-1"
    assert ticket.key == "OPS-12"
    assert ticket.url == f"{BASE_URL}/browse/OPS-12"
    assert ticket.note == "Created OPS-12."
    audit.assert_called_once_with("operator", AuditAction.JIRA_TICKET_CREATED, "OPS-12")

    assert create_route.call_count == 1
    request = create_route.calls.last.request
    assert request.headers["Authorization"] == basic_auth_header()
    assert request.headers["Accept"] == "application/json"
    assert request.headers["Content-Type"] == "application/json"
    # The ticket carries exactly the body that JIRA accepted.
    assert sent_bodies(create_route) == [ticket.payload]
    assert ticket.payload["fields"]["project"] == {"key": "OPS"}
    assert ticket.payload["fields"]["issuetype"] == {"name": "Task"}
    assert ticket.payload["fields"]["labels"] == ["opspilot"]


def test_priority_rejected_is_retried_once_without_priority(create_route, audit):
    create_route.mock(
        side_effect=[
            httpx.Response(400, json=PRIORITY_REJECTED),
            httpx.Response(201, json=CREATED),
        ]
    )

    ticket = create(audit=audit)

    first, second = sent_bodies(create_route)  # exactly two POSTs
    assert first["fields"]["priority"] == {"name": "Highest"}
    assert first["fields"]["labels"] == ["opspilot"]
    assert "priority" not in second["fields"]
    assert second["fields"]["labels"] == ["opspilot", "severity-critical"]

    assert ticket.dry_run is False
    assert ticket.key == "OPS-12"
    assert ticket.payload == second  # the body that was accepted, not the first one
    assert "severity was added as a label" in ticket.note
    audit.assert_called_once_with("operator", AuditAction.JIRA_TICKET_CREATED, "OPS-12")


def test_priority_named_in_an_error_message_is_also_retried(create_route):
    rejected = {"errorMessages": ["The Priority selected is invalid."], "errors": {}}
    create_route.mock(
        side_effect=[httpx.Response(400, json=rejected), httpx.Response(201, json=CREATED)]
    )

    ticket = create()

    assert ticket.dry_run is False
    assert create_route.call_count == 2


def test_the_priority_retry_happens_only_once(create_route, audit):
    create_route.mock(return_value=httpx.Response(400, json=PRIORITY_REJECTED))

    ticket = create(audit=audit)

    assert ticket.dry_run is True
    assert create_route.call_count == 2
    assert ticket.payload == sent_bodies(create_route)[-1]  # the last body that was tried
    audit.assert_not_called()


# --- create_ticket: dry runs ----------------------------------------------------


def test_guest_never_calls_jira_even_though_it_is_configured(create_route, audit):
    settings = make_settings()
    assert settings.jira_configured

    ticket = create(role=Role.GUEST, settings=settings, audit=audit)

    # The role is enforced inside create_ticket: no HTTP call was made at all.
    assert create_route.call_count == 0
    assert ticket.dry_run is True
    assert (ticket.key, ticket.url) == (None, None)
    assert ticket.note.startswith("Guest session")
    # The payload is the exact body an operator would send.
    assert ticket.payload == build_issue_payload(
        make_issue(), make_remediation(), project_key="OPS", issue_type="Task", labels=["opspilot"]
    )
    audit.assert_not_called()


@pytest.mark.parametrize("role", ["guest", "admin", "OPERATOR", "", None])
def test_anything_other_than_the_operator_role_is_a_dry_run(create_route, audit, role):
    ticket = create(role=role, audit=audit)

    assert ticket.dry_run is True
    assert create_route.call_count == 0
    audit.assert_not_called()


@pytest.mark.parametrize(
    "missing", ["JIRA_BASE_URL", "JIRA_EMAIL", "JIRA_API_TOKEN", "JIRA_PROJECT_KEY"]
)
def test_missing_configuration_is_a_dry_run(create_route, audit, missing):
    ticket = create(settings=make_settings(**{missing: None}), audit=audit)

    assert ticket.dry_run is True
    assert "not configured" in ticket.note
    assert create_route.call_count == 0
    audit.assert_not_called()


def test_dry_run_payload_shows_a_placeholder_when_the_project_key_is_missing():
    ticket = create(settings=make_settings(JIRA_PROJECT_KEY=None))

    assert ticket.payload["fields"]["project"] == {"key": UNKNOWN_PROJECT_KEY}


@pytest.mark.parametrize(
    "body",
    [
        {"json": LABEL_REJECTED},
        {"json": {"errorMessages": ["Something else is wrong."], "errors": {}}},
        {"text": "<html>Bad Request</html>"},
    ],
)
def test_status_400_for_another_reason_is_a_dry_run_after_one_call(create_route, audit, body):
    create_route.mock(return_value=httpx.Response(400, **body))

    ticket = create(audit=audit)

    assert ticket.dry_run is True
    assert create_route.call_count == 1
    assert "did not create the ticket (HTTP 400)" in ticket.note
    assert "contains spaces" not in ticket.note  # users see a friendly note, not the raw answer
    assert ticket.payload == sent_bodies(create_route)[0]
    audit.assert_not_called()


@pytest.mark.parametrize(("status", "calls"), [(401, 1), (403, 1), (404, 1), (500, 2)])
def test_error_statuses_are_a_dry_run_with_the_status_code(create_route, audit, status, calls):
    create_route.mock(return_value=httpx.Response(status, text="error page"))

    ticket = create(audit=audit)

    assert ticket.dry_run is True
    assert (ticket.key, ticket.url) == (None, None)
    assert f"HTTP {status}" in ticket.note
    assert create_route.call_count == calls  # a server error is retried once, the others are not
    audit.assert_not_called()


def test_unreachable_jira_is_a_dry_run(create_route, audit):
    create_route.mock(side_effect=httpx.ConnectTimeout("slow"))

    ticket = create(audit=audit)

    assert ticket.dry_run is True
    assert "could not be reached" in ticket.note
    assert create_route.call_count == 2
    audit.assert_not_called()


@pytest.mark.parametrize(
    "body",
    [
        {"json": {"id": "10001"}},  # no key
        {"json": {"key": "ops-12"}},  # not the shape of a ticket key
        {"json": {"key": "OPS-12/../../admin"}},  # would change where the link points
        {"json": {"key": "OPS-12\n"}},
        {"json": ["OPS-12"]},
        {"text": "<html>Created</html>"},
    ],
)
def test_success_status_without_a_valid_key_counts_as_created_but_is_not_linked(
    create_route, audit, body
):
    create_route.mock(return_value=httpx.Response(201, **body))

    ticket = create(audit=audit)

    # JIRA said "created", so the ticket is reported and audited as real ...
    assert ticket.dry_run is False
    audit.assert_called_once_with("operator", AuditAction.JIRA_TICKET_CREATED, "OPS (key unknown)")
    # ... but no key is shown and no link is built from what JIRA sent.
    assert (ticket.key, ticket.url) == (None, None)
    assert "Look for it on the JIRA board" in ticket.note
    assert create_route.call_count == 1  # and it is not sent a second time


# --- Credentials stay secret ------------------------------------------------------


@pytest.mark.parametrize(
    "answer",
    [
        {"return_value": httpx.Response(201, json=CREATED)},
        {"return_value": httpx.Response(400, json=LABEL_REJECTED)},
        {"return_value": httpx.Response(401, text="Unauthorized")},
        {"return_value": httpx.Response(500, text="Server error")},
        {"return_value": httpx.Response(201, text="not json")},
        {"side_effect": httpx.ConnectError(f"cannot connect as {FAKE_ENV['JIRA_EMAIL']}")},
    ],
)
def test_token_and_email_never_appear_in_a_note(create_route, answer):
    create_route.mock(**answer)

    assert_no_credentials(create().note)


def test_guest_and_unconfigured_notes_do_not_contain_credentials():
    assert_no_credentials(create(role=Role.GUEST).note)
    assert_no_credentials(create(settings=make_settings(JIRA_BASE_URL=None)).note)


def test_nothing_secret_is_logged_when_a_ticket_is_rejected(create_route, monkeypatch):
    logged = []

    def record(logger, event, **fields):
        logged.append((event, fields))

    monkeypatch.setattr(http, "log_event", record)
    monkeypatch.setattr(jira, "log_event", record)
    create_route.mock(return_value=httpx.Response(403, json={"errorMessages": ["Forbidden"]}))

    ticket = create()

    assert [event for event, _ in logged] == ["http_call_answered", "jira_ticket_rejected"]
    assert_no_credentials(repr(logged))
    assert BASE_URL not in repr(logged)
    assert ticket.payload["fields"]["summary"] not in repr(logged)


# --- check_connection -----------------------------------------------------------


def test_check_passes_when_sign_in_and_project_work(respx_mock, issue_types_route):
    myself = respx_mock.get(MYSELF_URL).mock(return_value=httpx.Response(200, json={}))

    result = check_connection(make_settings())

    assert result == (True, "project OPS reachable, issue type: Task")
    assert myself.call_count == 1
    assert myself.calls.last.request.headers["Authorization"] == basic_auth_header()
    assert issue_types_route.call_count == 1


def test_check_fails_when_the_credentials_are_rejected(respx_mock, issue_types_route):
    respx_mock.get(MYSELF_URL).mock(return_value=httpx.Response(401, text="Unauthorized"))

    result = check_connection(make_settings())

    assert result.ok is False
    assert "HTTP 401" in result.detail
    assert_no_credentials(result.detail)
    assert issue_types_route.call_count == 0  # no point in asking for the project


def test_check_fails_when_the_project_cannot_be_read(respx_mock, issue_types_route):
    respx_mock.get(MYSELF_URL).mock(return_value=httpx.Response(200, json={}))
    issue_types_route.mock(return_value=httpx.Response(404, json={"errorMessages": ["None"]}))

    result = check_connection(make_settings())

    assert result.ok is False
    assert "project OPS" in result.detail
    assert "HTTP 404" in result.detail


def test_check_fails_when_jira_cannot_be_reached(respx_mock):
    myself = respx_mock.get(MYSELF_URL).mock(side_effect=httpx.ConnectError("refused"))

    result = check_connection(make_settings())

    assert result.ok is False
    assert "could not be reached" in result.detail
    assert myself.call_count == 2


def test_check_reports_not_configured_without_any_call(respx_mock):
    myself = respx_mock.get(MYSELF_URL).mock(return_value=httpx.Response(200, json={}))

    result = check_connection(make_settings(JIRA_API_TOKEN=None))

    assert result == (False, "not configured")
    assert myself.call_count == 0
