"""Notification Agent: sends a formatted incident summary to Slack.

``build_slack_payload`` builds the message as Slack "blocks" (header, severity
counts, top fixes, JIRA tickets, footer). ``send_notification`` posts it through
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
    Severity,
    SlackResult,
    sort_by_severity,
)
from opspilot.safety import escape_slack

MAX_TOP_FIXES = 3
HEADER_TEXT = "OpsPilot incident summary"

# Slack's limit for the text of a section block.
SECTION_TEXT_LIMIT = 3000
# Room kept free in a section for a closing "… and N more" line.
MORE_LINE_ROOM = 30
# The most characters one piece of untrusted text may take up, after escaping.
MAX_TITLE_LENGTH = 150
MAX_FIX_LENGTH = 300
MAX_FILE_NAME_LENGTH = 80
MAX_KEY_LENGTH = 40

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


def _section(title: str, items: list[str]) -> dict[str, Any]:
    """Build a section block: a bold title, then one item per line.

    Only whole items are kept, as many as fit into Slack's limit. The rest is
    summed up as "… and N more", so a link is never cut in half.
    """
    text = f"*{title}*"
    for position, item in enumerate(items):
        if len(text) + len(item) + 1 > SECTION_TEXT_LIMIT - MORE_LINE_ROOM:
            text += f"\n… and {len(items) - position} more"
            break
        text += f"\n{item}"
    return {"type": "section", "text": _mrkdwn(text)}


def _plural(count: int, noun: str) -> str:
    """Return a count with its noun, for example ``1 issue`` or ``1,234 lines``."""
    return f"{count:,} {noun}" if count == 1 else f"{count:,} {noun}s"


def _fallback_text(counts: Counter[Severity], file_name: str) -> str:
    """Build the short plain text Slack shows in notifications (counts only)."""
    total = sum(counts.values())
    if total == 0:
        return f"OpsPilot: no issues found in {file_name}"
    by_severity = ", ".join(
        f"{counts[severity]} {severity.value}" for severity in SEVERITY_ORDER if counts[severity]
    )
    return f"OpsPilot: {_plural(total, 'issue')} ({by_severity}) in {file_name}"


def _top_fix_items(issues: list[Issue], remediations: list[Remediation]) -> list[str]:
    """Describe the most severe issues, each with the first step of its fix."""
    remediation_by_issue = {remediation.issue_id: remediation for remediation in remediations}
    items = []
    for number, issue in enumerate(sort_by_severity(issues)[:MAX_TOP_FIXES], start=1):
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
    if ticket.url is not None and _LINKABLE_URL.fullmatch(ticket.url):
        return f"<{escape_slack(ticket.url)}|{key}>"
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
        notifications, ``blocks`` is the formatted message.
    """
    counts = Counter(issue.severity for issue in issues)
    file_name = _safe(source_name, MAX_FILE_NAME_LENGTH)
    count_fields = [
        _mrkdwn(f"*{severity.value.capitalize()}*\n{counts[severity]}")
        for severity in SEVERITY_ORDER
    ]
    top_fixes = _top_fix_items(issues, remediations) or ["No issues found."]
    tickets = _ticket_items(jira_tickets, issues) or ["No tickets were created."]
    footer = f"Source: {file_name} · {_plural(lines_analysed, 'line')} analysed"
    blocks = [
        {"type": "header", "text": {"type": "plain_text", "text": HEADER_TEXT}},
        {"type": "section", "fields": count_fields},
        _section("Top fixes", top_fixes),
        _section("JIRA tickets", tickets),
        {"type": "context", "elements": [_mrkdwn(footer)]},
    ]
    return {"text": _fallback_text(counts, file_name), "blocks": blocks}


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
