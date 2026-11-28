"""Tests that drive the real Streamlit app (headless) with a fake LLM.

``AppTest`` runs ``app.py`` in this process without a browser. The settings and
the LLM are replaced by fakes, so nothing here needs credentials or a network.
"""

import argon2
import pytest
from streamlit.testing.v1 import AppTest

from opspilot import auth
from opspilot.config import PROJECT_ROOT
from opspilot.models import Role
from opspilot.ui import session as session_module
from tests.factories import make_settings
from tests.test_pipeline import scripted_llm

APP_FILE = str(PROJECT_ROOT / "app.py")
OPERATOR_PASSWORD = "correct horse battery staple"
# A cheap hash keeps the tests fast; verification works with any cost setting.
OPERATOR_HASH = argon2.PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash(
    OPERATOR_PASSWORD
)


@pytest.fixture
def app(monkeypatch):
    """Return the app, started on the landing screen, with fake settings and LLM."""
    settings = make_settings(OPERATOR_PASSWORD_HASH=OPERATOR_HASH)
    monkeypatch.setattr(session_module, "load_settings", lambda **kwargs: settings)
    monkeypatch.setattr(session_module, "OpenRouterLLM", lambda settings: scripted_llm())
    # The settings and the LLM are cached per process: start each test with a clean cache.
    session_module.get_settings.clear()
    session_module.get_llm.clear()
    yield AppTest.from_file(APP_FILE, default_timeout=30).run()
    session_module.get_settings.clear()
    session_module.get_llm.clear()


def _leaf_elements(node):
    """Yield every element below ``node`` (containers are walked, not returned)."""
    children = getattr(node, "children", None)
    if children:
        for child in children.values():
            yield from _leaf_elements(child)
    else:
        yield node


def page_text(app: AppTest) -> str:
    """Return the text of everything on the page, for simple "is it shown" checks."""
    parts = []
    for root in (app.main, app.sidebar):
        for element in _leaf_elements(root):
            parts.append(str(getattr(element, "value", "")))
            parts.append(str(getattr(element, "label", "")))
    return " ".join(parts)


def enter_as_guest(app: AppTest) -> AppTest:
    return app.button(key="guest_button").click().run()


def sign_in(app: AppTest, username: str, password: str) -> AppTest:
    app.text_input[0].set_value(username)
    app.text_input[1].set_value(password)
    return app.button[1].click().run()  # the "Sign in" button of the form


def test_landing_screen_offers_guest_and_operator_sign_in(app):
    assert not app.exception
    assert [button.label for button in app.button] == ["Continue as guest", "Sign in"]
    assert [field.label for field in app.text_input] == ["Username", "Password"]
    assert "Try it in 30 seconds" in page_text(app)
    assert app.session_state["auth"].role is None


def test_guest_enters_with_one_click_and_sees_the_pipeline(app):
    enter_as_guest(app)
    assert not app.exception
    assert app.session_state["auth"].role is Role.GUEST
    text = page_text(app)
    assert "Log Classifier Agent" in text  # the idle agent pipeline is shown
    assert "3 of 3 live analyses left" in text
    assert "dry-run" in text


def test_guest_run_shows_trace_results_and_counts_one_run(app):
    enter_as_guest(app)
    app.button(key="quick_start_run").click().run()
    assert not app.exception
    run = app.session_state["current_run"]
    assert run.result is not None
    assert run.result.error is None
    assert len(run.result.issues) == 2
    assert app.session_state["auth"].live_runs_used == 1
    text = page_text(app)
    assert "2 of 3 live analyses left" in text
    assert "Database connection pool exhausted" in text  # an issue title from the fake LLM
    assert [tab.label for tab in app.tabs] == [
        "Issues (2)",
        "Remediation",
        "Runbook",
        "Integrations",
    ]


def test_a_click_that_arrives_after_the_quota_ran_out_starts_nothing(app):
    enter_as_guest(app)
    # The page was drawn with the Run button enabled. Now the quota runs out and the
    # click still arrives, as it could from a tampered or out-of-date page.
    app.session_state["auth"].live_runs_used = auth.GUEST_MAX_LIVE_RUNS
    app.button(key="quick_start_run").click().run()
    assert not app.exception
    assert app.session_state["auth"].live_runs_used == auth.GUEST_MAX_LIVE_RUNS  # not counted
    assert "current_run" not in app.session_state  # and no run was started
    assert app.button(key="quick_start_run").disabled
    assert "used all 3 live analyses" in page_text(app)


def test_guest_limit_is_enforced_inside_the_start_function_itself(app):
    def script() -> None:
        import streamlit as st

        from opspilot import auth
        from opspilot.ui import analysis, session

        guest = session.auth_session()
        auth.continue_as_guest(guest)
        guest.live_runs_used = auth.GUEST_MAX_LIVE_RUNS
        # No button involved: the function is called directly.
        st.session_state["outcome"] = analysis.start_live_run(analysis.first_sample_source())

    script_run = AppTest.from_function(script, default_timeout=30).run()
    assert not script_run.exception
    assert "used all 3 live analyses" in script_run.session_state["outcome"]
    assert "current_run" not in script_run.session_state
    assert script_run.session_state["auth"].live_runs_used == auth.GUEST_MAX_LIVE_RUNS


def test_operator_signs_in_with_the_right_password(app):
    sign_in(app, "operator", OPERATOR_PASSWORD)
    assert not app.exception
    assert app.session_state["auth"].role is Role.OPERATOR
    assert "Operator" in page_text(app)


def test_wrong_password_is_refused_with_a_generic_message(app):
    sign_in(app, "operator", "wrong password")
    assert app.session_state["auth"].role is None
    assert app.session_state["auth"].failed_attempts == 1
    errors = [error.value for error in app.error]
    assert len(errors) == 1
    assert "Wrong username or password" in errors[0]


def test_five_failures_lock_the_sign_in_form(app):
    for _ in range(auth.MAX_FAILED_ATTEMPTS):
        sign_in(app, "operator", "wrong password")
    assert auth.seconds_until_unlock(app.session_state["auth"]) > 0
    # Even the right password is refused while the session is locked.
    sign_in(app, "operator", OPERATOR_PASSWORD)
    assert app.session_state["auth"].role is None
    assert any("Too many failed attempts" in warning.value for warning in app.warning)


def test_sign_out_returns_to_the_landing_screen_and_forgets_the_run(app):
    enter_as_guest(app)
    app.button(key="quick_start_run").click().run()
    sign_out = next(button for button in app.button if button.label == "Sign out")
    sign_out.click().run()
    assert app.session_state["auth"].role is None
    assert "current_run" not in app.session_state
    assert [button.label for button in app.button] == ["Continue as guest", "Sign in"]
    # The guest quota survives signing out and in again.
    enter_as_guest(app)
    assert app.session_state["auth"].live_runs_used == 1


def test_idle_operator_session_expires(app):
    sign_in(app, "operator", OPERATOR_PASSWORD)
    session = app.session_state["auth"]
    session.last_activity -= auth.SESSION_TIMEOUT_SECONDS + 1
    app.run()
    assert app.session_state["auth"].role is None
    assert any("expired" in warning.value for warning in app.warning)


def test_missing_llm_configuration_disables_live_runs_but_not_the_app(monkeypatch):
    settings = make_settings(OPENROUTER_API_KEY=None)
    monkeypatch.setattr(session_module, "load_settings", lambda **kwargs: settings)
    session_module.get_settings.clear()
    session_module.get_llm.clear()
    app = AppTest.from_file(APP_FILE, default_timeout=30).run()
    enter_as_guest(app)
    assert not app.exception
    assert app.button(key="quick_start_run").disabled
    assert "not configured" in page_text(app)
    session_module.get_settings.clear()
    session_module.get_llm.clear()


def test_an_unexpected_error_shows_a_friendly_message_not_a_stack_trace(app, monkeypatch):
    def broken() -> None:
        raise RuntimeError("internal detail that visitors must not see")

    monkeypatch.setattr("opspilot.ui.landing.render_try_it_panel", broken)
    app.run()
    assert not app.exception  # nothing escapes to Streamlit's own error box
    errors = [error.value for error in app.error]
    assert errors == ["Something went wrong on our side. Please reload the page and try again."]
    assert "internal detail" not in page_text(app)
