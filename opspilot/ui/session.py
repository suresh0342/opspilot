"""Shared resources and per-session state for the Streamlit UI.

Streamlit re-runs the whole script on every click. Two mechanisms keep things
alive between those re-runs:

* ``st.cache_resource`` - one object shared by all visitors (settings, the LLM
  client). Created once per server process.
* ``st.session_state`` - one private store per browser session (who is signed
  in, the current run). Stored on the server, so a visitor cannot edit it.
"""

from dataclasses import dataclass, field

import streamlit as st

from opspilot.auth import AuthSession
from opspilot.config import Settings, load_settings
from opspilot.graph import PipelineDeps
from opspilot.llm import OpenRouterLLM, StructuredLLM
from opspilot.logging_setup import configure_logging
from opspilot.models import AgentTrace, RunResult
from opspilot.pipeline import PipelineRunner


@dataclass
class CurrentRun:
    """The run shown on the Analyse page."""

    run_id: str
    source_name: str
    is_replay: bool = False
    # The latest trace row of each step, keyed by step key.
    rows: dict[str, AgentTrace] = field(default_factory=dict)
    # Set when the run has finished.
    result: RunResult | None = None


@st.cache_resource(show_spinner=False)
def get_settings() -> Settings:
    """Load and validate the settings once, and set up redacted logging."""
    settings = load_settings(use_streamlit_secrets=True)
    configure_logging(settings.secret_values())
    return settings


@st.cache_resource(show_spinner=False)
def get_llm() -> StructuredLLM | None:
    """Return the shared LLM client, or None when live analysis is not configured."""
    settings = get_settings()
    return OpenRouterLLM(settings) if settings.llm_configured else None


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
        deps = PipelineDeps(settings=get_settings(), llm=get_llm())
        st.session_state["runner"] = PipelineRunner(deps)
    return st.session_state["runner"]


def current_run() -> CurrentRun | None:
    """Return the run shown on the Analyse page, if any."""
    return st.session_state.get("current_run")


def set_current_run(run: CurrentRun | None) -> None:
    """Replace the run shown on the Analyse page."""
    st.session_state["current_run"] = run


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
