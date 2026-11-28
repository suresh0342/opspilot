"""The "Past incidents" page: stored runs with pagination, a severity filter and sorting.

Streamlit runs the page again on every click. To avoid asking the database the
same question each time, the answers are remembered for a short while
(``st.cache_data``). The memory is shared by all visitors, which is fine: the
history is the same for everyone.
"""

from datetime import datetime

import streamlit as st

from opspilot.models import SEVERITY_ORDER, Severity
from opspilot.safety import escape_html
from opspilot.storage.repository import IncidentPage, IncidentSummary, IssueRecord
from opspilot.ui.session import get_storage
from opspilot.ui.theme import badge, severity_badge
from opspilot.ui.trace import format_duration

ALL_SEVERITIES = "All severities"
NEWEST_FIRST = "Newest first"
OLDEST_FIRST = "Oldest first"
PAGE_KEY = "history_page"
UNAVAILABLE = (
    "The incident history is not available right now. Analysis still works fully; "
    "results are just not stored."
)
# How long an answer of the database is reused before it is asked again.
CACHE_SECONDS = 30


class _HistoryUnavailableError(Exception):
    """The database did not answer. Raised (not returned) so that the failure is not cached."""


@st.cache_data(ttl=CACHE_SECONDS, show_spinner=False)
def _load_page(page: int, severity: Severity | None, newest_first: bool) -> IncidentPage:
    """Read one page of incidents from the database."""
    found = get_storage().list_incidents(page=page, severity=severity, newest_first=newest_first)
    if found is None:
        raise _HistoryUnavailableError
    return found


@st.cache_data(ttl=CACHE_SECONDS, show_spinner=False)
def _load_issues(incident_id: int) -> list[IssueRecord]:
    """Read the issues of one incident from the database."""
    issues = get_storage().get_issues(incident_id)
    if issues is None:
        raise _HistoryUnavailableError
    return issues


def forget_cached_history() -> None:
    """Forget the remembered answers. Called after a run was saved, so that it shows up at once."""
    _load_page.clear()
    _load_issues.clear()


def _go_to_first_page() -> None:
    """Called when a filter changes: the old page number may no longer exist."""
    st.session_state[PAGE_KEY] = 1


def _format_time(moment: datetime) -> str:
    return moment.strftime("%d %b %Y, %H:%M UTC")


def _counts_html(incident: IncidentSummary) -> str:
    counts = {
        Severity.CRITICAL: incident.critical_count,
        Severity.HIGH: incident.high_count,
        Severity.MEDIUM: incident.medium_count,
        Severity.LOW: incident.low_count,
    }
    badges = [
        badge(f"{counts[severity]} {severity.value}", severity.value)
        for severity in SEVERITY_ORDER
        if counts[severity]
    ]
    return " ".join(badges) or badge("no issues", "ok")


def _issues_html(issues: list[IssueRecord]) -> str:
    rows = []
    for issue in issues:
        ticket = f" {badge(issue.jira_key, 'accent')}" if issue.jira_key else ""
        cause = ""
        if issue.root_cause:
            cause = f'<div class="op-muted op-small">{escape_html(issue.root_cause)}</div>'
        rows.append(
            f"<li>{severity_badge(issue.severity)}{ticket} "
            f"<strong>{escape_html(issue.title)}</strong> "
            f'<span class="op-muted">· {escape_html(issue.affected_service)} · '
            f"seen {issue.occurrences:,} time(s)</span>{cause}</li>"
        )
    return f'<ul class="op-list op-plain-list">{"".join(rows)}</ul>'


def _render_incident(incident: IncidentSummary) -> None:
    with st.container(border=True):
        st.html(
            f'<div class="op-title">{escape_html(incident.source_name)}</div>'
            f'<div class="op-muted op-small">{escape_html(_format_time(incident.started_at))} · '
            f"{incident.lines_analysed:,} lines · {format_duration(incident.duration_ms)} · "
            f"{escape_html(incident.source_kind)}</div>"
            f'<p class="op-text" style="margin-top:8px">{escape_html(incident.summary)}</p>'
            f"{_counts_html(incident)}"
        )
        # The issues are only loaded when the visitor asks for them.
        if incident.total_issues and st.toggle("Show issues", key=f"show_issues_{incident.id}"):
            try:
                st.html(_issues_html(_load_issues(incident.id)))
            except _HistoryUnavailableError:
                st.caption(UNAVAILABLE)


def render_history_page() -> None:
    """Draw the Past incidents page."""
    st.html(
        '<div class="op-section-title op-page-title">Past incidents</div>'
        '<div class="op-muted op-page-subtitle">Runs by signed-in operators are stored here. '
        "Guests can read the history, but guest runs are not saved.</div>"
    )
    storage = get_storage()
    if not storage.available:
        st.info(UNAVAILABLE)
        return

    filter_column, sort_column = st.columns(2)
    severity_choice = filter_column.selectbox(
        "Severity",
        [ALL_SEVERITIES, *[severity.value for severity in SEVERITY_ORDER]],
        on_change=_go_to_first_page,
        help="Show incidents that have at least one issue of this severity.",
    )
    order = sort_column.selectbox(
        "Sort by date", [NEWEST_FIRST, OLDEST_FIRST], on_change=_go_to_first_page
    )
    severity = None if severity_choice == ALL_SEVERITIES else Severity(severity_choice)

    try:
        with st.spinner("Loading incidents..."):
            page = _load_page(st.session_state.get(PAGE_KEY, 1), severity, order == NEWEST_FIRST)
    except _HistoryUnavailableError:
        st.info(UNAVAILABLE)
        return
    if page.total == 0:
        st.info("No incidents match yet. Operator runs appear here after they finish.")
        return
    if page.page > page.pages:
        # The remembered page no longer exists (fewer incidents match now): show the last one.
        st.session_state[PAGE_KEY] = page.pages
        st.rerun()

    st.caption(f"{page.total} incident(s), page {page.page} of {page.pages}")
    for incident in page.items:
        _render_incident(incident)
    if page.pages > 1:
        st.pagination(page.pages, key=PAGE_KEY)
