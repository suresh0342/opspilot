"""The result area: top metrics and the Issues / Remediation / Runbook / Integrations tabs.

All text that comes from the log or from the LLM is shown through
``escape_html`` (inside ``st.html``) or through ``st.code``, both of which
display it as plain text.
"""

import json

import streamlit as st

from opspilot.models import (
    SEVERITY_ORDER,
    AgentStatus,
    ErrorGroup,
    Issue,
    Remediation,
    RunResult,
    Severity,
    describe_severity_counts,
    sort_by_severity,
)
from opspilot.safety import escape_html
from opspilot.ui.theme import badge, metric_cards_html, mode_badge, severity_badge
from opspilot.ui.trace import format_duration
from opspilot.wording import plural


def metrics_html(result: RunResult | None) -> str:
    """Return the four top metric cards. Numbers that are not known yet show a dash."""
    lines = issues = critical_text = total_time = "-"
    lines_hint, issues_hint, critical_hint = "waiting for a run", "", ""
    critical = 0
    if result is not None:
        # Shown below every number that does not exist (yet).
        not_known = "run did not finish" if result.error else "analysing"
        lines_hint = issues_hint = critical_hint = not_known
    if result is not None and result.preprocess is not None:
        lines = f"{result.preprocess.total_lines:,}"
        lines_hint = "by the pre-processor"
        total_time = format_duration(result.total_duration_ms())
    if result is not None and _is_classified(result):
        critical = result.severity_counts()[Severity.CRITICAL]
        not_critical = [issue for issue in result.issues if issue.severity is not Severity.CRITICAL]
        issues = str(len(result.issues))
        issues_hint = describe_severity_counts(not_critical)  # "2 high, 1 low"
        critical_text = str(critical)
        critical_hint = _approval_hint(result, critical)
    return metric_cards_html(
        [
            ("Lines analysed", lines, lines_hint),
            ("Issues found", issues, issues_hint),
            ("Critical", critical_text, critical_hint),
            ("Total time", total_time, "agent working time" if total_time != "-" else ""),
        ],
        critical_index=2 if critical else -1,
    )


def _approval_hint(result: RunResult, critical: int) -> str:
    """Say below the number of critical issues where their approval stands."""
    if not critical:
        return "no approval needed"
    if result.approval is None:
        return "need approval"
    return f"{len(result.approval.approved_issue_ids)} approved"


def _is_classified(result: RunResult) -> bool:
    """Return True once the Log Classifier Agent has finished, so issue counts are final."""
    return any(row.agent == "classifier" and row.status is AgentStatus.DONE for row in result.trace)


def _text(label: str, text: str) -> str:
    """Return a labelled paragraph of escaped text."""
    return (
        f'<div class="op-label">{escape_html(label)}</div>'
        f'<p class="op-text">{escape_html(text)}</p>'
    )


def _render_issue(issue: Issue) -> None:
    with st.container(border=True):
        seen = f"seen {issue.occurrences:,} time(s)"
        if issue.first_seen and issue.last_seen:
            seen += f" between {issue.first_seen} and {issue.last_seen}"
        st.html(
            f"{severity_badge(issue.severity)} {badge(issue.id)} "
            f"{badge(issue.category.value.replace('_', ' '))}"
            f'<div class="op-title" style="margin-top:8px">{escape_html(issue.title)}</div>'
            f'<div class="op-muted" style="font-size:0.86rem">'
            f"{escape_html(issue.affected_service)} · {escape_html(seen)}</div>"
            f'<p class="op-text" style="margin-top:8px">{escape_html(issue.summary)}</p>'
        )
        with st.expander(f"Evidence ({len(issue.evidence_lines)} log lines)"):
            # st.code shows the raw lines as plain text; nothing in them is interpreted.
            st.code("\n".join(issue.evidence_lines), language=None, wrap_lines=True)


def _unassigned_error_groups(result: RunResult) -> list[ErrorGroup]:
    """Return the groups of errors that the classifier did not assign to any issue."""
    if result.preprocess is None or not _is_classified(result):
        return []
    assigned = {group_id for issue in result.issues for group_id in issue.group_ids}
    return [
        group
        for group in result.preprocess.groups
        if group.level in ("ERROR", "FATAL") and group.group_id not in assigned
    ]


def _render_unassigned_groups(result: RunResult) -> None:
    """List the errors that are part of no issue, so that nothing from the log is hidden."""
    groups = _unassigned_error_groups(result)
    if not groups:
        return
    with st.expander(f"Errors that are not part of an issue ({plural(len(groups), 'group')})"):
        st.caption(
            "The Log Classifier Agent did not treat these repeated errors as a problem of "
            "their own. They are listed here so that you can check that yourself."
        )
        # st.code shows the text as plain text; nothing in it is interpreted.
        lines = [f"{group.count:>6,} x  {group.signature}" for group in groups]
        st.code("\n".join(lines), language=None, wrap_lines=True)


def _render_issues_tab(result: RunResult) -> None:
    if not result.issues:
        if result.error:
            # A run that stopped early has not looked at the log, or not at all of it.
            st.info("This run did not finish, so there are no issues to show.")
        else:
            st.info("No issues were found in this log.")
        _render_unassigned_groups(result)
        return
    present = [severity for severity in SEVERITY_ORDER if result.severity_counts()[severity]]
    selected = st.pills(
        "Filter by severity",
        options=present,
        default=present,
        selection_mode="multi",
        format_func=lambda severity: f"{severity.value} ({result.severity_counts()[severity]})",
        key=f"severity_filter_{result.run_id}",
    )
    shown = [issue for issue in sort_by_severity(result.issues) if issue.severity in selected]
    if not shown:
        st.caption("No issues match the selected severities.")
    for issue in shown:
        _render_issue(issue)
    _render_unassigned_groups(result)


def _render_remediation(issue: Issue, fix: Remediation) -> None:
    steps = "".join(f"<li>{escape_html(step)}</li>" for step in fix.fix_steps)
    percent = round(fix.confidence * 100)
    with st.container(border=True):
        st.html(
            f"{severity_badge(issue.severity)} {badge(issue.id)} "
            f"{badge(f'{percent}% confidence', 'accent')}"
            f'<div class="op-title" style="margin-top:8px">{escape_html(issue.title)}</div>'
            f"{_text('Root cause hypothesis', fix.root_cause_hypothesis)}"
            f'<div class="op-label">Fix steps</div><ol class="op-list">{steps}</ol>'
            f"{_text('Why this should work', fix.rationale)}"
            f'<div class="op-label">Confidence</div>'
            f'<div class="op-bar"><span style="width:{percent}%"></span></div>'
        )


def _render_remediation_tab(result: RunResult) -> None:
    fixes = {fix.issue_id: fix for fix in result.remediations}
    issues = [issue for issue in sort_by_severity(result.issues) if issue.id in fixes]
    if not issues:
        st.info("No fixes to show for this run.")
        return
    for issue in issues:
        _render_remediation(issue, fixes[issue.id])


def _render_runbook_tab(result: RunResult) -> None:
    if result.runbook is None:
        st.info("No runbook was produced for this run.")
        return
    st.download_button(
        "Download runbook (.md)",
        data=result.runbook.markdown,
        file_name=f"opspilot-runbook-{result.run_id}.md",
        mime="text/markdown",
        icon=":material/download:",
        key=f"download_runbook_{result.run_id}",
    )
    with st.container(border=True):
        # The markdown is built by our own code from sanitised text (see
        # agents/cookbook.py), and Streamlit does not render raw HTML here.
        st.markdown(result.runbook.markdown)


def _render_integrations_tab(result: RunResult) -> None:
    if result.slack is None and not result.jira_tickets:
        st.info("This run produced no Slack message or JIRA tickets.")
        return
    if result.slack is not None:
        channel = f" to {result.slack.channel}" if result.slack.channel else ""
        st.html(
            f'<div class="op-section-title">Slack message{escape_html(channel)} '
            f"{mode_badge(dry_run=result.slack.dry_run)}</div>"
            f'<p class="op-text op-muted">{escape_html(result.slack.note)}</p>'
        )
        with st.expander("Exact Slack payload", expanded=result.slack.dry_run):
            st.code(json.dumps(result.slack.payload, indent=2), language="json")
    if result.jira_tickets:
        st.html('<div class="op-section-title">JIRA tickets</div>')
    for ticket in result.jira_tickets:
        with st.container(border=True):
            title = ticket.key or f"Ticket for {ticket.issue_id}"
            st.html(
                f'<span class="op-title">{escape_html(title)}</span> '
                f"{mode_badge(dry_run=ticket.dry_run)}"
                f'<p class="op-text op-muted">{escape_html(ticket.note)}</p>'
            )
            # Only link to https URLs that our own JIRA client built.
            if ticket.url and ticket.url.startswith("https://"):
                st.link_button(f"Open {title} in JIRA", ticket.url)
            with st.expander("Exact JIRA payload"):
                st.code(json.dumps(ticket.payload, indent=2), language="json")


def render_result_tabs(result: RunResult) -> None:
    """Draw the four result tabs for a run."""
    issues_tab, remediation_tab, runbook_tab, integrations_tab = st.tabs(
        [f"Issues ({len(result.issues)})", "Remediation", "Runbook", "Integrations"]
    )
    with issues_tab:
        _render_issues_tab(result)
    with remediation_tab:
        _render_remediation_tab(result)
    with runbook_tab:
        _render_runbook_tab(result)
    with integrations_tab:
        _render_integrations_tab(result)
