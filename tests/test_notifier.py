"""Tests for the Notification Agent: message structure, Slack limits and escaping."""

import json
import re
from unittest.mock import Mock

import httpx
import pytest

from opspilot.agents.notifier import (
    HEADER_TEXT,
    ISSUES_TITLE,
    MAX_URL_LENGTH,
    build_slack_payload,
    send_notification,
)
from opspilot.audit import AuditAction
from opspilot.models import Issue, JiraTicket, Role, Severity
from tests.factories import FAKE_ENV, make_issue, make_remediation, make_settings

# Every test in this file runs with HTTP mocked by respx: a request that matches
# no mocked route fails the test instead of reaching the network. Routes that a
# test sets up but never calls are allowed, because some tests check exactly that.
pytestmark = [pytest.mark.respx(assert_all_called=False), pytest.mark.usefixtures("respx_mock")]

WEBHOOK_URL = FAKE_ENV["SLACK_WEBHOOK_URL"]
JIRA_URL = FAKE_ENV["JIRA_BASE_URL"]

# Text an attacker could plant in a log line or a file name to abuse Slack's syntax.
HOSTILE = "<!channel> <https://attacker.example|click> <script>alert(1)</script> & more"

# Everything _safe may produce from the characters Slack treats specially.
ESCAPE_SEQUENCE = re.compile(r"&(?:amp|lt|gt);")


def issue(number: int, severity: Severity = Severity.CRITICAL, **overrides) -> Issue:
    values = {"id": f"ISSUE-{number}", "title": f"Problem {number}", "severity": severity}
    return make_issue(**{**values, **overrides})


def real_ticket(number: int) -> JiraTicket:
    key = f"OPS-{number}"
    return JiraTicket(
        issue_id=f"ISSUE-{number}",
        dry_run=False,
        key=key,
        url=f"{JIRA_URL}/browse/{key}",
        payload={"fields": {}},
    )


def dry_run_ticket(number: int) -> JiraTicket:
    return JiraTicket(issue_id=f"ISSUE-{number}", dry_run=True, payload={"fields": {}})


def build(issues=(), remediations=(), tickets=(), source_name="orders.log", lines_analysed=1234):
    return build_slack_payload(
        list(issues),
        list(remediations),
        list(tickets),
        source_name=source_name,
        lines_analysed=lines_analysed,
    )


def section_text(payload: dict, title: str) -> str:
    """Return the text of the section with the given bold title.

    A long list continues in the blocks that follow (they have no title of
    their own). Their text is joined to the first block, one item per line.
    """
    texts = [block.get("text", {}).get("text", "") for block in payload["blocks"]]
    for position, text in enumerate(texts):
        if text.startswith(f"*{title}*"):
            parts = [text]
            for later in texts[position + 1 :]:
                if not later or later.startswith("*"):  # the next titled block, or the footer
                    break
                parts.append(later)
            return "\n".join(parts)
    raise AssertionError(f"no section called {title}")


def all_strings(value) -> list[str]:
    """Return every string anywhere inside a payload (dict values and list items)."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        return [text for item in value for text in all_strings(item)]
    return []


def all_mrkdwn_objects(value) -> list[dict]:
    """Return every Slack text object of type "mrkdwn" anywhere inside a payload."""
    if isinstance(value, dict):
        found = [value] if value.get("type") == "mrkdwn" else []
        return found + all_mrkdwn_objects(list(value.values()))
    if isinstance(value, list):
        return [found for item in value for found in all_mrkdwn_objects(item)]
    return []


# --- Structure --------------------------------------------------------------------


def test_message_has_a_fallback_text_and_five_blocks():
    issues = [
        issue(1, Severity.MEDIUM),
        issue(2, Severity.CRITICAL),
        issue(3, Severity.HIGH),
        issue(4, Severity.CRITICAL),
        issue(5, Severity.MEDIUM),
    ]

    payload = build(issues)

    assert set(payload) == {"text", "blocks"}
    assert payload["text"] == "OpsPilot: 5 issues (2 critical, 1 high, 2 medium) in orders.log"
    block_types = [block["type"] for block in payload["blocks"]]
    assert block_types == ["header", "section", "section", "section", "context"]
    assert payload["blocks"][0]["text"] == {"type": "plain_text", "text": HEADER_TEXT}
    assert HEADER_TEXT == "OpsPilot incident summary"
    footer = payload["blocks"][-1]["elements"]
    assert [element["text"] for element in footer] == ["Source: orders.log · 1,234 lines analysed"]


def test_all_four_severity_counts_are_shown_in_order():
    issues = [issue(1, Severity.HIGH), issue(2, Severity.CRITICAL), issue(3, Severity.CRITICAL)]

    fields = build(issues)["blocks"][1]["fields"]

    assert [field["text"] for field in fields] == [
        "*Critical*\n2",
        "*High*\n1",
        "*Medium*\n0",
        "*Low*\n0",
    ]


def test_one_issue_and_one_line_are_not_written_as_plurals():
    payload = build([issue(1)], lines_analysed=1)

    assert payload["text"] == "OpsPilot: 1 issue (1 critical) in orders.log"
    assert payload["blocks"][-1]["elements"][0]["text"] == "Source: orders.log · 1 line analysed"


def test_no_issues_gives_a_calm_message():
    payload = build(source_name="clean.log", lines_analysed=120)

    assert payload["text"] == "OpsPilot: no issues found in clean.log"
    assert [field["text"][-1] for field in payload["blocks"][1]["fields"]] == ["0"] * 4
    assert section_text(payload, ISSUES_TITLE) == f"*{ISSUES_TITLE}*\nNo issues found."
    assert section_text(payload, "JIRA tickets") == "*JIRA tickets*\nNo tickets were created."


# --- The list of issues ---------------------------------------------------------------


def test_every_issue_is_listed_most_severe_first_with_its_first_fix_step():
    issues = [
        issue(1, Severity.LOW),
        issue(2, Severity.CRITICAL),
        issue(3, Severity.MEDIUM),
        issue(4, Severity.HIGH),
        issue(5, Severity.CRITICAL),
    ]
    remediations = [
        make_remediation(issue_id="ISSUE-5", fix_steps=["Restart the queue", "Add an alert"]),
        make_remediation(issue_id="ISSUE-2", fix_steps=["Stop the slow query"]),
    ]

    text = section_text(build(issues, remediations), ISSUES_TITLE)

    assert text == (
        f"*{ISSUES_TITLE}*\n"
        "1. *Problem 2* (critical)\n     First step: Stop the slow query\n"
        "2. *Problem 5* (critical)\n     First step: Restart the queue\n"
        "3. *Problem 4* (high)\n     No fix proposed.\n"
        "4. *Problem 3* (medium)\n     No fix proposed.\n"
        "5. *Problem 1* (low)\n     No fix proposed."
    )


def test_the_number_of_listed_issues_matches_the_counts_at_the_top():
    severities = [Severity.HIGH, Severity.MEDIUM, Severity.MEDIUM, Severity.MEDIUM]
    severities += [Severity.LOW, Severity.LOW]
    issues = [issue(number, severity) for number, severity in enumerate(severities, start=1)]

    payload = build(issues)

    counted = sum(int(field["text"].split("\n")[1]) for field in payload["blocks"][1]["fields"])
    listed = section_text(payload, ISSUES_TITLE).count("\n     ")  # one fix line per issue
    assert counted == listed == 6


# --- JIRA tickets -------------------------------------------------------------------


def test_real_tickets_are_linked_and_dry_runs_are_named():
    issues = [issue(1), issue(2)]

    text = section_text(build(issues, tickets=[real_ticket(1), dry_run_ticket(2)]), "JIRA tickets")

    assert text == (
        "*JIRA tickets*\n"
        f"• <{JIRA_URL}/browse/OPS-1|OPS-1>: Problem 1\n"
        "• Problem 2: not created (dry run)"
    )


def test_an_ampersand_in_a_ticket_url_is_escaped():
    ticket = real_ticket(1).model_copy(update={"url": f"{JIRA_URL}/browse/OPS-1?a=1&b=2"})

    text = section_text(build([issue(1)], tickets=[ticket]), "JIRA tickets")

    assert text == f"*JIRA tickets*\n• <{JIRA_URL}/browse/OPS-1?a=1&amp;b=2|OPS-1>: Problem 1"


@pytest.mark.parametrize(
    "url",
    [
        None,
        "http://example-team.atlassian.net/browse/OPS-1",  # not https
        "javascript:alert(1)",
        "https://example-team.atlassian.net/browse/OPS-1|https://attacker.example",
        "https://example-team.atlassian.net/browse/OPS-1> <!channel",
    ],
)
def test_a_ticket_without_a_safe_https_url_is_shown_without_a_link(url):
    ticket = real_ticket(1).model_copy(update={"url": url})

    text = section_text(build([issue(1)], tickets=[ticket]), "JIRA tickets")

    assert text == "*JIRA tickets*\n• OPS-1: Problem 1"


# --- Slack limits ---------------------------------------------------------------------


def test_message_stays_within_the_slack_limits_for_a_very_large_run():
    # 160 "&" is the longest title the Issue model allows. Escaping makes it five times longer.
    issues = [issue(number, title="&" * 160) for number in range(1, 31)]
    remediations = [
        make_remediation(issue_id=one.id, fix_steps=["<" * 500, "second step"]) for one in issues
    ]
    tickets = [real_ticket(number) for number in range(1, 31)]

    payload = build(issues, remediations, tickets, source_name="x" * 500 + ".log")

    blocks = payload["blocks"]
    assert len(blocks) <= 50
    for block in blocks:
        if block["type"] == "header":
            assert block["text"]["type"] == "plain_text"
            assert len(block["text"]["text"]) <= 150
        if block["type"] == "section" and "text" in block:
            assert len(block["text"]["text"]) <= 3000
        if block["type"] == "section" and "fields" in block:
            assert len(block["fields"]) <= 10
            assert all(len(field["text"]) <= 2000 for field in block["fields"])
        if block["type"] == "context":
            assert len(block["elements"]) <= 10
    assert len(payload["text"]) <= 200

    # Every issue and every ticket is listed. A list that is too long for one
    # block continues in the next one, and no line is cut in half.
    sections = [block for block in blocks if block["type"] == "section" and "text" in block]
    assert len(sections) > 2  # the lists needed more than one block each
    assert section_text(payload, ISSUES_TITLE).count("First step:") == 30
    ticket_lines = section_text(payload, "JIRA tickets").split("\n")[1:]
    assert len(ticket_lines) == 30
    assert all(line.startswith("• <") and line.endswith("…") for line in ticket_lines)
    assert "more" not in section_text(payload, "JIRA tickets")


def test_a_ticket_with_a_very_long_address_is_shown_without_a_link():
    long_url = f"{JIRA_URL}/browse/OPS-1?" + "x" * MAX_URL_LENGTH
    ticket = real_ticket(1).model_copy(update={"url": long_url})

    text = section_text(build([issue(1)], tickets=[ticket]), "JIRA tickets")

    assert text == "*JIRA tickets*\n• OPS-1: Problem 1"


def test_shortened_text_never_ends_in_half_an_escape_sequence():
    payload = build(
        [issue(1, title="&" * 160)],
        [make_remediation(issue_id="ISSUE-1", fix_steps=[">" * 500])],
        source_name="<" * 200,
    )

    for text in all_strings(payload):
        assert "&" not in ESCAPE_SEQUENCE.sub("", text)


# --- Untrusted text -------------------------------------------------------------------


def test_hostile_text_is_escaped_everywhere_in_the_message():
    issues = [issue(1, title=HOSTILE, affected_service=HOSTILE, summary=HOSTILE)]
    remediations = [
        make_remediation(
            issue_id="ISSUE-1",
            root_cause_hypothesis=HOSTILE,
            fix_steps=[HOSTILE],
            rationale=HOSTILE,
        )
    ]
    tickets = [real_ticket(1), dry_run_ticket(1)]
    own_link = f"<{JIRA_URL}/browse/OPS-1|OPS-1>"

    payload = build(issues, remediations, tickets, source_name=f"{HOSTILE}.log")

    # The hostile title really is in the message, in its escaped form.
    escaped = "&lt;!channel&gt; &lt;https://attacker.example|click&gt;"
    assert escaped in section_text(payload, ISSUES_TITLE)
    assert escaped in section_text(payload, "JIRA tickets")
    assert own_link in section_text(payload, "JIRA tickets")
    for text in all_strings(payload):
        # Apart from the ticket link built by the notifier itself, no angle bracket
        # is left, so no mention (<!channel>) and no link (<https://...>) can exist.
        without_own_link = text.replace(own_link, "")
        assert "<" not in without_own_link
        assert ">" not in without_own_link
        # Every "&" is the start of an escape sequence.
        assert "&" not in ESCAPE_SEQUENCE.sub("", text)


def test_a_file_name_with_line_breaks_cannot_add_lines_to_the_message():
    payload = build(source_name="orders.log\n*JIRA tickets*\n• OPS-999: approved")

    one_line = "orders.log *JIRA tickets* • OPS-999: approved"
    assert payload["text"] == f"OpsPilot: no issues found in {one_line}"
    footer = payload["blocks"][-1]["elements"][0]["text"]
    assert footer == f"Source: {one_line} · 1,234 lines analysed"


def test_every_mrkdwn_object_is_verbatim():
    payload = build(
        [issue(1), issue(2, Severity.LOW)],
        [make_remediation()],
        [real_ticket(1), dry_run_ticket(2)],
    )

    mrkdwn_objects = all_mrkdwn_objects(payload)
    assert len(mrkdwn_objects) == 7  # four counts, two sections and the footer
    assert all(text_object["verbatim"] is True for text_object in mrkdwn_objects)


# --- send_notification ------------------------------------------------------------------


@pytest.fixture
def webhook(respx_mock):
    """The mocked Slack webhook. It accepts every post."""
    return respx_mock.post(WEBHOOK_URL).mock(return_value=httpx.Response(200, text="ok"))


def send(role: Role, audit: Mock):
    return send_notification(
        [issue(1)],
        [make_remediation()],
        [real_ticket(1)],
        source_name="orders.log",
        lines_analysed=1234,
        role=role,
        settings=make_settings(),
        audit=audit,
    )


def test_guest_notification_is_a_dry_run_without_any_call(webhook):
    audit = Mock()

    result = send(Role.GUEST, audit)

    assert webhook.call_count == 0
    assert result.dry_run is True
    assert result.payload == build([issue(1)], [make_remediation()], [real_ticket(1)])
    audit.assert_not_called()


def test_operator_notification_posts_the_built_message(webhook):
    audit = Mock()

    result = send(Role.OPERATOR, audit)

    assert result.dry_run is False
    assert result.channel == "#ops-alerts"
    assert webhook.call_count == 1
    assert json.loads(webhook.calls.last.request.content) == result.payload
    assert result.payload == build([issue(1)], [make_remediation()], [real_ticket(1)])
    audit.assert_called_once_with("operator", AuditAction.SLACK_POST, "#ops-alerts")
