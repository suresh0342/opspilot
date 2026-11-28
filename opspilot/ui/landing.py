"""The landing screen: continue as guest, or sign in as operator."""

import math

import streamlit as st

from opspilot import auth
from opspilot.auth import GUEST_MAX_LIVE_RUNS
from opspilot.models import Role
from opspilot.ui.session import auth_session, get_settings, get_storage
from opspilot.ui.theme import brand_html, numbered_steps_html
from opspilot.uploads import max_upload_bytes

HERO_HTML = (
    '<div class="op-hero">'
    f"{brand_html()}"
    "<h1>From noisy ops logs to a <span>fix plan</span> in seconds.</h1>"
    "<p>OpsPilot is a team of AI agents that reads a log file, finds the real issues, "
    "proposes fixes, writes a runbook and prepares the Slack message and JIRA tickets, "
    "with a human approving anything critical.</p>"
    '<div class="op-chips">'
    '<span class="op-chip">7-step agent pipeline</span>'
    '<span class="op-chip">Live agent trace</span>'
    '<span class="op-chip">Human approval gate</span>'
    '<span class="op-chip">Sensitive data masked</span>'
    '<span class="op-chip">Slack and JIRA with dry-run</span>'
    "</div></div>"
)

TRY_IT_STEPS = [
    ("Continue as guest", "One click, no account needed."),
    ("Pick a sample log", "Three realistic incidents are bundled, or upload your own."),
    ("Press Run", "Watch each agent work, then explore issues, fixes and the runbook."),
]


def render_try_it_panel() -> None:
    """Show the short "Try it in 30 seconds" guide for first-time visitors."""
    st.html('<div class="op-section-title">Try it in 30 seconds</div>')
    st.html(numbered_steps_html(TRY_IT_STEPS))


def _render_guest_card() -> None:
    megabytes = max_upload_bytes(Role.GUEST) // (1024 * 1024)
    with st.container(border=True):
        st.subheader("Continue as guest")
        st.caption(
            f"No account needed. {GUEST_MAX_LIVE_RUNS} live analyses per session, uploads up "
            f"to {megabytes} MB, Slack and JIRA always in dry-run mode, read-only history."
        )
        if st.button("Continue as guest", type="primary", width="stretch", key="guest_button"):
            auth.continue_as_guest(auth_session())
            st.rerun()


def _render_operator_card() -> None:
    session = auth_session()
    settings = get_settings()
    with st.container(border=True):
        st.subheader("Operator sign-in")
        st.caption("Operators post to Slack, create JIRA tickets and approve them.")
        wait = auth.seconds_until_unlock(session)
        if wait > 0:
            minutes = math.ceil(wait / 60)
            st.warning(f"Too many failed attempts. Try again in about {minutes} minute(s).")
        with st.form("operator_sign_in", border=False):
            username = st.text_input(
                "Username", max_chars=auth.MAX_CREDENTIAL_LENGTH, autocomplete="username"
            )
            password = st.text_input(
                "Password",
                type="password",
                max_chars=auth.MAX_CREDENTIAL_LENGTH,
                autocomplete="current-password",
            )
            # The button stays usable during a lockout: a disabled button would not
            # come back by itself when the wait is over. The lockout is enforced in
            # auth.sign_in_operator, which refuses every attempt until then.
            submitted = st.form_submit_button("Sign in", width="stretch")
        if submitted:
            # Every attempt, successful or not, is written to the audit log.
            result = auth.sign_in_operator(
                session, username, password, settings, get_storage().record_audit
            )
            if result.success or auth.seconds_until_unlock(session) > 0:
                # Signed in, or locked just now: draw the page again in its new state.
                st.rerun()
            st.error(result.message)


def render_landing() -> None:
    """Draw the landing screen."""
    st.html(HERO_HTML)
    guest_column, operator_column = st.columns(2, gap="medium")
    with guest_column:
        _render_guest_card()
    with operator_column:
        _render_operator_card()
    render_try_it_panel()
