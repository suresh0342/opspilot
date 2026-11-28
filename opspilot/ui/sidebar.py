"""The left panel: current role, navigation, log source picker, Run button and sign-out."""

import streamlit as st

from opspilot import auth
from opspilot.errors import UploadError
from opspilot.masking import MASKING_NOTICE
from opspilot.models import Role
from opspilot.samples import SAMPLES, get_sample
from opspilot.ui.analysis import (
    LogSource,
    is_run_in_progress,
    live_run_block_reason,
    sample_source,
    start_live_run,
    start_replay,
)
from opspilot.ui.session import (
    PAGE_ANALYSE,
    PAGE_HISTORY,
    auth_session,
    current_page,
    get_settings,
    get_storage,
    reset_session,
)
from opspilot.ui.theme import badge, brand_html
from opspilot.uploads import ALLOWED_EXTENSIONS, max_upload_bytes, safe_filename, validate_upload

SOURCE_SAMPLE = "Bundled sample"
SOURCE_UPLOAD = "Upload a log"


def _render_role(session: auth.AuthSession) -> None:
    if session.role is Role.OPERATOR:
        text = "<strong>Operator</strong><br>Real Slack posts and JIRA tickets, with approval."
        tone = "ok"
    else:
        left = auth.live_runs_left(session)
        text = (
            f"<strong>Guest</strong><br>{left} of {auth.GUEST_MAX_LIVE_RUNS} live analyses left. "
            "Slack and JIRA are dry-run only."
        )
        tone = "accent"
    role_name = session.role.value if session.role else "guest"
    st.html(f'<div class="op-role">{badge(role_name, tone)}<br>{text}</div>')


def _render_status(role: Role) -> None:
    """Show, for the current role, whether Slack, JIRA and the history are live."""
    settings = get_settings()
    is_operator = role is Role.OPERATOR

    def mode(configured: bool) -> str:
        return badge("live", "ok") if is_operator and configured else badge("dry run", "warn")

    history = badge("on", "ok") if get_storage().available else badge("off", "muted")
    st.html(
        '<div class="op-status">'
        f"<span>Slack {mode(settings.slack_configured)}</span>"
        f"<span>JIRA {mode(settings.jira_configured)}</span>"
        f"<span>History {history}</span>"
        "</div>"
    )


def _pick_source(role: Role) -> LogSource | None:
    """Let the user choose a sample or upload a file. Returns None when nothing usable is chosen."""
    mode = st.radio(
        "Log source", [SOURCE_SAMPLE, SOURCE_UPLOAD], horizontal=True, label_visibility="collapsed"
    )
    if mode == SOURCE_SAMPLE:
        # The options are the sample keys (plain text); the titles are only for display.
        key = st.selectbox(
            "Sample log",
            [item.key for item in SAMPLES],
            format_func=lambda sample_key: get_sample(sample_key).title,
        )
        sample = get_sample(key)
        st.caption(sample.description)
        return sample_source(sample)

    megabytes = max_upload_bytes(role) // (1024 * 1024)
    uploaded = st.file_uploader(
        f"Log file ({' or '.join(ALLOWED_EXTENSIONS)}, up to {megabytes} MB)",
        type=[extension.lstrip(".") for extension in ALLOWED_EXTENSIONS],
        max_upload_size=megabytes,
    )
    st.caption(MASKING_NOTICE)
    if uploaded is None:
        return None
    try:
        # Size, extension and encoding are checked on the server, whatever the browser sent.
        text = validate_upload(uploaded.name, uploaded.getvalue(), role)
    except UploadError as error:
        st.error(error.user_message)
        return None
    return LogSource(name=safe_filename(uploaded.name), text=text, kind="upload")


def _render_run_controls(role: Role) -> None:
    source = _pick_source(role)
    reason = live_run_block_reason()
    if st.button(
        "Run analysis",
        type="primary",
        icon=":material/play_arrow:",
        width="stretch",
        disabled=source is None or reason is not None,
    ):
        error = start_live_run(source)
        if error is None:
            st.rerun()
        st.error(error)
    if reason is not None:
        st.caption(reason)
    # A replay needs no LLM call and is not counted against the guest limit.
    is_sample = source is not None and source.sample is not None
    if is_sample and st.button(
        "Replay saved run",
        icon=":material/replay:",
        width="stretch",
        disabled=is_run_in_progress(),
        help="Shows a recorded analysis of this sample. No AI call, no quota used.",
    ):
        error = start_replay(source.sample)
        if error is None:
            st.rerun()
        st.error(error)


def render_sidebar() -> None:
    """Draw the left panel and react to its buttons."""
    session = auth_session()
    role = session.role or Role.GUEST
    with st.sidebar:
        st.html(brand_html())
        _render_role(session)
        _render_status(role)
        st.segmented_control(
            "Page",
            [PAGE_ANALYSE, PAGE_HISTORY],
            default=PAGE_ANALYSE,
            required=True,
            key="page",
            label_visibility="collapsed",
            width="stretch",
        )
        st.divider()

        if current_page() == PAGE_ANALYSE:
            _render_run_controls(role)
            st.divider()
        if st.button("Sign out", icon=":material/logout:", width="stretch"):
            auth.sign_out(session)
            reset_session()
            st.rerun()
