"""OpsPilot: the Streamlit entry point.

Run locally with::

    streamlit run app.py

Streamlit runs this file from top to bottom on every user interaction, so it
only decides which screen to show. The screens live in ``opspilot/ui``.
"""

# The imports from the package come after the freshness check on purpose:
# ruff: noqa: E402

from pathlib import Path

import streamlit as st

import code_freshness

# After an update of a running app, Python can still hold the old modules of
# the package in memory. This drops them, so that the imports below load the
# files that are on disk now. It must stay above every import from opspilot.
code_freshness.forget_outdated_modules("opspilot", Path(__file__).parent / "opspilot")

from opspilot import auth
from opspilot.logging_setup import get_logger, log_failure
from opspilot.models import Role
from opspilot.ui.analysis import render_analysis_page
from opspilot.ui.history import render_history_page
from opspilot.ui.landing import render_landing
from opspilot.ui.session import (
    PAGE_HISTORY,
    auth_session,
    current_page,
    get_settings,
    pop_notice,
    reset_session,
    set_notice,
    start_over_if_code_changed,
)
from opspilot.ui.sidebar import render_sidebar
from opspilot.ui.theme import inject_css

logger = get_logger("opspilot.app")

SESSION_EXPIRED = (
    f"Your operator session expired after {auth.SESSION_TIMEOUT_SECONDS // 60} minutes "
    "without activity."
)
APP_UPDATED = "OpsPilot was updated while you were using it. Your session has started again."
UNEXPECTED_ERROR = "Something went wrong on our side. Please reload the page and try again."


def main() -> None:
    """Show the landing screen or the app, depending on the sign-in state."""
    if start_over_if_code_changed():
        set_notice(APP_UPDATED)
    get_settings()  # loads and validates the configuration once per server start
    session = auth_session()

    if session.role is Role.OPERATOR and auth.is_session_expired(session):
        auth.sign_out(session)
        reset_session()
        set_notice(SESSION_EXPIRED)

    if session.role is None:
        notice = pop_notice()
        if notice:
            st.warning(notice)
        render_landing()
        return

    auth.touch(session)
    render_sidebar()
    if current_page() == PAGE_HISTORY:
        render_history_page()
    else:
        render_analysis_page()


st.set_page_config(
    page_title="OpsPilot",
    page_icon=":material/explore:",
    layout="wide",
    initial_sidebar_state="auto",  # open on desktop, closed on phones
)
inject_css()
try:
    main()
except Exception as error:  # the visitor must never see a stack trace
    log_failure(logger, "page_crashed", error)
    st.error(UNEXPECTED_ERROR)
