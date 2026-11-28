"""The human approval gate: decide which critical issues may become JIRA tickets."""

import streamlit as st

from opspilot.models import ApprovalDecision, Issue, Role
from opspilot.safety import escape_html
from opspilot.ui.session import CurrentRun, auth_session, get_runner, get_settings
from opspilot.ui.theme import badge, severity_badge


def _explanation() -> str:
    """Say in plain words what approving will do for the current role."""
    settings = get_settings()
    if auth_session().role is not Role.OPERATOR:
        return (
            "You are a guest, so approving shows the exact ticket that would be created "
            "(dry run). Nothing is sent to JIRA."
        )
    if not settings.jira_configured:
        return "JIRA is not configured, so approved tickets are shown as a dry run."
    return (
        f"Each approved issue becomes a real JIRA ticket in project {settings.jira_project_key}. "
        "Rejected issues get no ticket."
    )


def _issue_html(issue: Issue) -> str:
    return (
        f"{severity_badge(issue.severity)} {badge(issue.id)}"
        f'<div class="op-title" style="margin-top:6px">{escape_html(issue.title)}</div>'
        f'<div class="op-muted" style="font-size:0.86rem">'
        f"{escape_html(issue.affected_service)} · seen {issue.occurrences:,} time(s)</div>"
    )


def render_approval_panel(run: CurrentRun) -> None:
    """Draw the approval form and pass the decision to the paused run."""
    issues = run.preview.issues if run.preview else []
    waiting = [issue for issue in issues if issue.id in run.pending_issue_ids]
    is_operator = auth_session().role is Role.OPERATOR
    if not waiting:
        # Nothing to decide (this should not happen): continue instead of leaving the run stuck.
        _send_decision(run, [])

    with st.container(border=True, key="approval_panel"):
        st.html(
            f'<div class="op-section-title" style="margin-top:0">'
            f"Approval needed {badge('human in the loop', 'warn')}</div>"
            f'<p class="op-text op-muted">{escape_html(_explanation())}</p>'
        )
        with st.form("approval_form", border=False):
            for issue in waiting:
                st.html(_issue_html(issue))
                # The label uses only our own issue ID: widget labels render
                # markdown, so they must never contain text from the log or the LLM.
                st.checkbox(
                    f"Create a JIRA ticket for {issue.id}",
                    value=True,
                    key=f"approve_{run.run_id}_{issue.id}",
                )
            approve_label = "Approve selected" if is_operator else "Approve selected (dry run)"
            approve_column, reject_column = st.columns(2)
            approved = approve_column.form_submit_button(
                approve_label, type="primary", width="stretch"
            )
            rejected = reject_column.form_submit_button("Reject all", width="stretch")

    if approved or rejected:
        chosen = [
            issue.id
            for issue in waiting
            if approved and st.session_state.get(f"approve_{run.run_id}_{issue.id}")
        ]
        _send_decision(run, chosen)


def _send_decision(run: CurrentRun, approved_issue_ids: list[str]) -> None:
    """Pass the decision to the paused run and draw the page again (the run continues)."""
    get_runner().decide(run.run_id, ApprovalDecision(approved_issue_ids=approved_issue_ids))
    run.pending_issue_ids = []
    run.preview = None
    st.rerun()
