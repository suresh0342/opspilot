"""Notification Agent: sends a formatted incident summary to Slack.

``build_slack_payload`` builds the message as Slack "blocks" (header, severity
counts, every issue with the first step of its fix, JIRA tickets, footer).
``send_notification`` posts it through
``opspilot.integrations.slack``, where the role is enforced: guests always get
a dry run.

Security: titles, fix steps and the file name come from the log, the LLM or the
user, so they are untrusted. Every such piece of text goes through ``_safe``,
which escapes Slack's control characters. Untrusted text can therefore never
create a mention such as ``<!channel>`` or a link. The only links in the
message are the ticket links built here from our own ticket data.
"""

import re
from collections import Counter
from typing import Any

from opspilot.audit import AuditFn, no_audit
from opspilot.config import Settings
from opspilot.integrations import slack
from opspilot.models import (
    SEVERITY_ORDER,
    Issue,
    JiraTicket,
    Remediation,
    Role,
    SlackResult,
    describe_severity_counts,
    sort_by_severity,
)
from opspilot.safety import escape_slack
from opspilot.wording import plural

HEADER_TEXT = "OpsPilot incident summary"
ISSUES_TITLE = "Issues, most severe first"
TICKETS_TITLE = "JIRA tickets"

# Slack's limit for the text of a section block.
SECTION_TEXT_LIMIT = 3000
# The most characters one piece of untrusted text may take up, after escaping.
MAX_TITLE_LENGTH = 150
MAX_FIX_LENGTH = 300
MAX_FILE_NAME_LENGTH = 80
MAX_KEY_LENGTH = 40
# A ticket address longer than this is not turned into a link. Every line of
# the message then stays far below Slack's limit for one section.
MAX_URL_LENGTH = 300

# Only an https address without spaces and without the characters of Slack's
# link syntax (< > |) is turned into a link.
_LINKABLE_URL = re.compile(r"https://[^\s<>|]+")


def _safe(text: str, max_length: int) -> str:
    """Make untrusted text safe for a Slack message and at most ``max_length`` long.

    The text becomes a single line, and ``&``, ``<`` and ``>`` are escaped,
    which switches off Slack's special syntax for mentions and links.
    """
    escaped = escape_slack(" ".join(text.split()))
    if len(escaped) <= max_length:
        return escaped
    shortened = escaped[: max_length - 1]
    # Do not leave half of an escape sequence (for example "&am") at the end.
    last_ampersand = shortened.rfind("&")
    if last_ampersand != -1 and ";" not in shortened[last_ampersand:]:
        shortened = shortened[:last_ampersand]
    return shortened + "…"


def _mrkdwn(text: str) -> dict[str, Any]:
    """Build a Slack text object in "mrkdwn", Slack's own light markup.

    ``verbatim`` tells Slack not to turn plain text such as ``@channel`` or a
    bare web address into a mention or a link.
    """
    return {"type": "mrkdwn", "text": text, "verbatim": True}


def _sections(title: str, items: list[str]) -> list[dict[str, Any]]:
    """Build section blocks: a bold title, then one item per line.

    Slack limits the text of one section. When the items do not fit into one
    block, the list simply continues in the next block. Only whole items are
    moved, so every item is shown and a link is never cut in half.
    """
    texts = [f"*{title}*"]
    for item in items:
        if len(texts[-1]) + len(item) + 1 > SECTION_TEXT_LIMIT:
            texts.append(item)  # this item starts the next block
        else:
            texts[-1] += f"\n{item}"
    return [{"type": "section", "text": _mrkdwn(text)} for text in texts]


def _fallback_text(issues: list[Issue], file_name: str) -> str:
    """Build the short plain text Slack shows in notifications (counts only)."""
    if not issues:
        return f"OpsPilot: no issues found in {file_name}"
    by_severity = describe_severity_counts(issues)  # "2 critical, 1 high"
    return f"OpsPilot: {plural(len(issues), 'issue')} ({by_severity}) in {file_name}"


def _issue_items(issues: list[Issue], remediations: list[Remediation]) -> list[str]:
    """Describe every issue, most severe first, each with the first step of its fix."""
    remediation_by_issue = {remediation.issue_id: remediation for remediation in remediations}
    items = []
    for number, issue in enumerate(sort_by_severity(issues), start=1):
        remediation = remediation_by_issue.get(issue.id)
        if remediation is not None and remediation.fix_steps:
            fix = f"First step: {_safe(remediation.fix_steps[0], MAX_FIX_LENGTH)}"
        else:
            fix = "No fix proposed."
        title = _safe(issue.title, MAX_TITLE_LENGTH)
        items.append(f"{number}. *{title}* ({issue.severity.value})\n     {fix}")
    return items


def _ticket_reference(ticket: JiraTicket) -> str:
    """Return the ticket key as a link to JIRA, or as plain text without a safe URL."""
    key = _safe(ticket.key or "ticket", MAX_KEY_LENGTH)
    url = ticket.url
    if url is not None and len(url) <= MAX_URL_LENGTH and _LINKABLE_URL.fullmatch(url):
        return f"<{escape_slack(url)}|{key}>"
    return key


def _ticket_items(jira_tickets: list[JiraTicket], issues: list[Issue]) -> list[str]:
    """Build one line per ticket: a link for a real ticket, a note for a dry run."""
    title_by_issue = {issue.id: issue.title for issue in issues}
    items = []
    for ticket in jira_tickets:
        title = _safe(title_by_issue.get(ticket.issue_id, ticket.issue_id), MAX_TITLE_LENGTH)
        if ticket.dry_run:
            items.append(f"• {title}: not created (dry run)")
        else:
            items.append(f"• {_ticket_reference(ticket)}: {title}")
    return items


def build_slack_payload(
    issues: list[Issue],
    remediations: list[Remediation],
    jira_tickets: list[JiraTicket],
    *,
    source_name: str,
    lines_analysed: int,
) -> dict[str, Any]:
    """Build the Slack message for one analysis run.

    Args:
        issues: all issues of the run (may be empty).
        remediations: the proposed fixes. Each one names its issue in ``issue_id``.
        jira_tickets: the outcome of the JIRA Agent (real tickets and dry runs).
        source_name: file name of the analysed log (untrusted: chosen by the user).
        lines_analysed: number of log lines that were analysed.

    Returns:
        The JSON body for the webhook: ``text`` is a short plain fallback for
        notifications, ``blocks`` is the formatted message. Every issue is
        listed. The classifier returns at most 12 issues, so the message stays
        far below Slack's limit of 50 blocks.
    """
    counts = Counter(issue.severity for issue in issues)
    file_name = _safe(source_name, MAX_FILE_NAME_LENGTH)
    count_fields = [
        _mrkdwn(f"*{severity.value.capitalize()}*\n{counts[severity]}")
        for severity in SEVERITY_ORDER
    ]
    issue_items = _issue_items(issues, remediations) or ["No issues found."]
    tickets = _ticket_items(jira_tickets, issues) or ["No tickets were created."]
    footer = f"Source: {file_name} · {plural(lines_analysed, 'line')} analysed"
    blocks = [
        {"type": "header", "text": {"type": "plain_text", "text": HEADER_TEXT}},
        {"type": "section", "fields": count_fields},
        *_sections(ISSUES_TITLE, issue_items),
        *_sections(TICKETS_TITLE, tickets),
        {"type": "context", "elements": [_mrkdwn(footer)]},
    ]
    return {"text": _fallback_text(issues, file_name), "blocks": blocks}


def send_notification(
    issues: list[Issue],
    remediations: list[Remediation],
    jira_tickets: list[JiraTicket],
    *,
    source_name: str,
    lines_analysed: int,
    role: Role,
    settings: Settings,
    audit: AuditFn = no_audit,
) -> SlackResult:
    """Build the summary and post it to Slack, or return it as a dry run. Never raises.

    Args:
        issues: all issues of the run.
        remediations: the proposed fixes.
        jira_tickets: the outcome of the JIRA Agent.
        source_name: file name of the analysed log.
        lines_analysed: number of log lines that were analysed.
        role: who is using the app. Guests always get a dry run.
        settings: the app settings.
        audit: records a real post in the audit log.

    Returns:
        The outcome, with the exact message and a note that says what happened.
    """
    payload = build_slack_payload(
        issues,
        remediations,
        jira_tickets,
        source_name=source_name,
        lines_analysed=lines_analysed,
    )
    return slack.post_to_slack(payload, role=role, settings=settings, audit=audit)
