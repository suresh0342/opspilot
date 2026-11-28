"""Shared resources and per-session state for the Streamlit UI.

Streamlit re-runs the whole script on every click. Two mechanisms keep things
alive between those re-runs:

* ``st.cache_resource`` - one object shared by all visitors (settings, the LLM
  client, the database access). Created once per server process.
* ``st.session_state`` - one private store per browser session (who is signed
  in, the current run). Stored on the server, so a visitor cannot edit it.
"""

import logging
import uuid
from dataclasses import dataclass, field

import streamlit as st

from opspilot.auth import AuthSession
from opspilot.config import Settings, load_settings
from opspilot.graph import PipelineDeps
from opspilot.llm import OpenRouterLLM, StructuredLLM
from opspilot.logging_setup import configure_logging, get_logger, log_event
from opspilot.models import AgentTrace, RunResult
from opspilot.pipeline import PipelineRunner
from opspilot.quota import GuestRunBudget
from opspilot.storage.db import get_engine
from opspilot.storage.repository import Storage

logger = get_logger(__name__)

PAGE_ANALYSE = "Analyse"
PAGE_HISTORY = "Past incidents"

# The hosting platform replaces the code of a running app after every push to
# GitHub: Streamlit then loads all modules again, while the server process, the
# caches and the browser sessions stay alive. This value is new every time this
# module is loaded, so it tells one version of the code from the next.
CODE_VERSION = uuid.uuid4().hex
_CODE_VERSION_KEY = "code_version"


def forget_shared_objects() -> None:
    """Empty Streamlit's caches, so that nothing built by older code is reused."""
    st.cache_resource.clear()
    st.cache_data.clear()


# Runs once for every load of this module, which means once for every version
# of the code: before the new code builds its own settings, LLM client and
# database access.
forget_shared_objects()


def start_over_if_code_changed() -> bool:
    """Start this browser session again if the app's code was replaced since it began.

    A session that began with older code still holds objects made by that code,
    for example its pipeline runner. It would keep running the old pipeline and
    show wrong values wherever old and new objects are compared. So everything
    the session remembers is dropped, and the visitor starts again.

    Returns:
        True when an existing session was reset (the caller tells the visitor).
    """
    if st.session_state.get(_CODE_VERSION_KEY) == CODE_VERSION:
        return False
    # A brand-new session has nothing stored yet. Anything else was put there
    # by other code than the code that is running now.
    began_with_other_code = len(st.session_state) > 0
    st.session_state.clear()
    st.session_state[_CODE_VERSION_KEY] = CODE_VERSION
    return began_with_other_code


@dataclass
class CurrentRun:
    """The run shown on the Analyse page."""

    run_id: str
    source_name: str
    is_replay: bool = False
    # The latest trace row of each step, keyed by step key.
    rows: dict[str, AgentTrace] = field(default_factory=dict)
    # While the run waits at the approval gate: the critical issue IDs to decide
    # on, and what the run has produced so far.
    pending_issue_ids: list[str] = field(default_factory=list)
    preview: RunResult | None = None
    # For a replay: the recorded run that is being shown step by step.
    replay_source: RunResult | None = None
    # Set when the run has finished.
    result: RunResult | None = None
    # A short note about saving the run to the history (shown under the results).
    history_note: str = ""


@st.cache_resource(show_spinner=False)
def get_settings() -> Settings:
    """Load and validate the settings once, and set up redacted logging."""
    settings = load_settings(use_streamlit_secrets=True)
    configure_logging(settings.secret_values())
    for problem in settings.problems:
        # The messages name the setting and the rule, never the value.
        log_event(logger, "settings_problem", level=logging.WARNING, detail=problem)
    return settings


@st.cache_resource(show_spinner=False)
def get_llm() -> StructuredLLM | None:
    """Return the shared LLM client, or None when live analysis is not configured."""
    settings = get_settings()
    return OpenRouterLLM(settings) if settings.llm_configured else None


@st.cache_resource(show_spinner=False)
def get_storage() -> Storage:
    """Return the shared database access. It works (as a no-op) without a database."""
    return Storage(get_engine(get_settings()))


@st.cache_resource(show_spinner=False)
def get_guest_run_budget() -> GuestRunBudget:
    """Return the one counter of live guest runs that all sessions share."""
    return GuestRunBudget()


def auth_session() -> AuthSession:
    """Return this browser session's sign-in state (created on first use)."""
    if "auth" not in st.session_state:
        st.session_state["auth"] = AuthSession()
    return st.session_state["auth"]


def get_runner() -> PipelineRunner:
    """Return this session's pipeline runner (created on first use).

    Each session has its own runner, so the state of one visitor's run is
    never stored together with another visitor's.
    """
    if "runner" not in st.session_state:
        deps = PipelineDeps(
            settings=get_settings(), llm=get_llm(), audit=get_storage().record_audit
        )
        st.session_state["runner"] = PipelineRunner(deps)
    return st.session_state["runner"]


def current_run() -> CurrentRun | None:
    """Return the run shown on the Analyse page, if any."""
    return st.session_state.get("current_run")


def set_current_run(run: CurrentRun | None) -> None:
    """Replace the run shown on the Analyse page."""
    st.session_state["current_run"] = run


def current_page() -> str:
    """Return the page the visitor is on (the Analyse page by default)."""
    return st.session_state.get("page", PAGE_ANALYSE)


def set_notice(message: str) -> None:
    """Remember a one-time message to show at the top of the next page render."""
    st.session_state["notice"] = message


def pop_notice() -> str | None:
    """Return the pending one-time message (if any) and forget it."""
    return st.session_state.pop("notice", None)


def reset_session() -> None:
    """Forget the run data of this session (used when signing out)."""
    for key in ("runner", "current_run"):
        st.session_state.pop(key, None)
