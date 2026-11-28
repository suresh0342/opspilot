"""Tests that drive the real Streamlit app (headless) with a fake LLM.

``AppTest`` runs ``app.py`` in this process without a browser. The settings and
the LLM are replaced by fakes and the database is a temporary SQLite file, so
nothing here needs credentials or a network.
"""

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session
from streamlit.testing.v1 import AppTest

from opspilot import auth
from opspilot.config import PROJECT_ROOT
from opspilot.errors import LLMUnavailableError
from opspilot.graph import UNRECOGNISED_LOG
from opspilot.masking import MASKING_NOTICE
from opspilot.models import Role
from opspilot.pipeline import PipelineRunner
from opspilot.quota import GUEST_RUNS_PER_HOUR
from opspilot.samples import SAMPLES
from opspilot.storage.db import get_engine
from opspilot.storage.migrate import run_migrations
from opspilot.storage.schema import AuditLogRow, IncidentRow
from opspilot.ui import analysis as analysis_module
from opspilot.ui import history as history_module
from opspilot.ui import session as session_module
from opspilot.ui.session import PAGE_ANALYSE, PAGE_HISTORY
from tests.factories import FAKE_ENV, make_password_hash, make_settings
from tests.fakes import FakeLLM
from tests.test_pipeline import scripted_llm

APP_FILE = str(PROJECT_ROOT / "app.py")
OPERATOR_PASSWORD = "correct horse battery staple"
OPERATOR_HASH = make_password_hash(OPERATOR_PASSWORD)
JIRA_BASE = FAKE_ENV["JIRA_BASE_URL"]


def clear_caches() -> None:
    """Forget the objects the app caches per server process."""
    session_module.get_settings.clear()
    session_module.get_llm.clear()
    session_module.get_storage.clear()
    session_module.get_guest_run_budget.clear()
    history_module.forget_cached_history()


def start_app(monkeypatch, settings, first_severity: str = "critical") -> AppTest:
    """Start the app on the landing screen with the given settings and a fake LLM."""
    monkeypatch.setattr(session_module, "load_settings", lambda **kwargs: settings)
    monkeypatch.setattr(
        session_module, "OpenRouterLLM", lambda settings: scripted_llm(first_severity)
    )
    clear_caches()
    return AppTest.from_file(APP_FILE, default_timeout=30).run()


@pytest.fixture
def settings(tmp_path):
    """Fake settings with an operator account and an empty temporary database."""
    database_url = f"sqlite:///{tmp_path / 'history.db'}"
    settings = make_settings(OPERATOR_PASSWORD_HASH=OPERATOR_HASH, DATABASE_URL=database_url)
    run_migrations(get_engine(settings))
    return settings


@pytest.fixture
def app(monkeypatch, settings):
    yield start_app(monkeypatch, settings)
    clear_caches()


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


def button(app: AppTest, label: str):
    return next(item for item in app.button if item.label == label)


def enter_as_guest(app: AppTest) -> AppTest:
    return app.button(key="guest_button").click().run()


def sign_in(app: AppTest, username: str, password: str) -> AppTest:
    app.text_input[0].set_value(username)
    app.text_input[1].set_value(password)
    return button(app, "Sign in").click().run()


def run_first_sample(app: AppTest) -> AppTest:
    return app.button(key="quick_start_run").click().run()


def open_history(app: AppTest) -> AppTest:
    """Switch to the Past incidents page with the navigation in the side panel."""
    return app.segmented_control(key="page").set_value(PAGE_HISTORY).run()


def stored(settings, row_type) -> list:
    with Session(get_engine(settings)) as session:
        return list(session.scalars(select(row_type).order_by(row_type.id)))


# --- landing and sign-in --------------------------------------------------------


def test_landing_screen_offers_guest_and_operator_sign_in(app):
    assert not app.exception
    assert [item.label for item in app.button] == ["Continue as guest", "Sign in"]
    assert [field.label for field in app.text_input] == ["Username", "Password"]
    text = page_text(app)
    assert "Try it in 30 seconds" in text
    assert "Sensitive data masked" in text  # one of the pills under the headline
    assert app.session_state["auth"].role is None


def test_guest_enters_with_one_click_and_sees_the_pipeline(app):
    enter_as_guest(app)
    assert not app.exception
    assert app.session_state["auth"].role is Role.GUEST
    text = page_text(app)
    assert "Log Classifier Agent" in text  # the idle agent pipeline is shown
    assert "Masks sensitive values, then groups repeated errors" in text  # the Pre-processor line
    # After sign-in there are two quick-start buttons, but no three-step guide any more.
    assert "Quick start" in text
    assert "Try it in 30 seconds" not in text
    assert "Continue as guest" not in text
    assert {"quick_start_run", "quick_start_replay"} <= {item.key for item in app.button}
    assert "3 of 3 live analyses left" in text
    assert "dry run" in text  # Slack and JIRA status for a guest


def test_operator_signs_in_and_the_attempts_are_audited(app, settings):
    sign_in(app, "operator", "wrong password")
    assert app.session_state["auth"].role is None
    assert app.error[0].value.startswith("Wrong username or password")
    sign_in(app, "operator", OPERATOR_PASSWORD)
    assert not app.exception
    assert app.session_state["auth"].role is Role.OPERATOR
    assert "Operator" in page_text(app)
    audit = [(row.actor_role, row.action, row.target) for row in stored(settings, AuditLogRow)]
    assert audit == [
        ("anonymous", "sign_in_failure", "operator"),
        ("operator", "sign_in_success", "operator"),
    ]


def test_five_failures_lock_the_sign_in_form(app):
    for _ in range(auth.MAX_FAILED_ATTEMPTS):
        sign_in(app, "operator", "wrong password")
    assert auth.seconds_until_unlock(app.session_state["auth"]) > 0
    assert any("Too many failed attempts" in warning.value for warning in app.warning)
    # The button stays usable, but during the lockout even the right password is refused.
    sign_in(app, "operator", OPERATOR_PASSWORD)
    assert app.session_state["auth"].role is None
    assert any("Too many failed attempts" in warning.value for warning in app.warning)


def test_idle_operator_session_expires(app):
    sign_in(app, "operator", OPERATOR_PASSWORD)
    session = app.session_state["auth"]
    session.last_activity -= auth.SESSION_TIMEOUT_SECONDS + 1
    app.run()
    assert app.session_state["auth"].role is None
    assert any("expired" in warning.value for warning in app.warning)


# --- a guest run: live trace, approval gate, dry-run results ---------------------


def test_guest_run_stops_at_the_approval_gate(app):
    enter_as_guest(app)
    run_first_sample(app)
    assert not app.exception
    run = app.session_state["current_run"]
    assert run.result is None
    assert run.pending_issue_ids == ["ISSUE-1"]
    assert app.session_state["auth"].live_runs_used == 1
    assert [box.label for box in app.checkbox] == ["Create a JIRA ticket for ISSUE-1"]
    assert button(app, "Approve selected (dry run)")
    assert button(app, "Reject all")
    text = page_text(app)
    assert "Approval needed" in text
    assert "Nothing is sent to JIRA" in text  # the guest explanation
    assert "Database connection pool exhausted" in text  # issues are already visible
    assert "An analysis is already running" in text  # no second run while this one waits


def test_guest_approval_finishes_the_run_with_dry_run_ticket_and_message(app, settings):
    enter_as_guest(app)
    run_first_sample(app)
    assert "need approval" in page_text(app)  # below the number of critical issues
    button(app, "Approve selected (dry run)").click().run()
    assert not app.exception
    result = app.session_state["current_run"].result
    assert result is not None
    assert result.error is None
    assert "need approval" not in page_text(app)
    assert "1 approved" in page_text(app)
    assert [ticket.dry_run for ticket in result.jira_tickets] == [True]
    assert result.slack.dry_run is True
    text = page_text(app)
    assert "2 of 3 live analyses left" in text
    assert "dry run" in text
    assert "Guest runs are not saved" in text
    assert stored(settings, IncidentRow) == []  # read-only history for guests
    assert [tab.label for tab in app.tabs] == [
        "Issues (2)",
        "Remediation",
        "Runbook",
        "Integrations",
    ]


def test_unticking_an_issue_or_rejecting_all_creates_no_ticket(app):
    enter_as_guest(app)
    run_first_sample(app)
    app.checkbox[0].uncheck()
    button(app, "Approve selected (dry run)").click().run()
    result = app.session_state["current_run"].result
    assert result.jira_tickets == []
    assert result.approval.rejected_issue_ids == ["ISSUE-1"]


def test_run_without_critical_issues_needs_no_approval(monkeypatch, settings):
    app = start_app(monkeypatch, settings, first_severity="high")
    enter_as_guest(app)
    run_first_sample(app)
    assert not app.exception
    result = app.session_state["current_run"].result
    assert result is not None  # finished without stopping at the gate
    assert result.approval is None
    assert "Not needed: no critical issues" in page_text(app)
    clear_caches()


# --- guest limits ---------------------------------------------------------------------


def test_a_click_that_arrives_after_the_quota_ran_out_starts_nothing(app):
    enter_as_guest(app)
    # The page was drawn with the Run button enabled. Now the quota runs out and the
    # click still arrives, as it could from a tampered or out-of-date page.
    app.session_state["auth"].live_runs_used = auth.GUEST_MAX_LIVE_RUNS
    run_first_sample(app)
    assert not app.exception
    assert app.session_state["auth"].live_runs_used == auth.GUEST_MAX_LIVE_RUNS  # not counted
    assert "current_run" not in app.session_state  # and no run was started
    assert app.button(key="quick_start_run").disabled
    assert "used all 3 live analyses" in page_text(app)


def test_guest_limit_is_enforced_inside_the_start_function_itself(app):
    def script() -> None:
        import streamlit as st

        from opspilot import auth
        from opspilot.samples import SAMPLES
        from opspilot.ui import analysis, session

        guest = session.auth_session()
        auth.continue_as_guest(guest)
        guest.live_runs_used = auth.GUEST_MAX_LIVE_RUNS
        # No button involved: the function is called directly.
        source = analysis.sample_source(SAMPLES[0])
        st.session_state["outcome"] = analysis.start_live_run(source)

    script_run = AppTest.from_function(script, default_timeout=30).run()
    assert not script_run.exception
    assert "used all 3 live analyses" in script_run.session_state["outcome"]
    assert "current_run" not in script_run.session_state
    assert script_run.session_state["auth"].live_runs_used == auth.GUEST_MAX_LIVE_RUNS


def use_up_the_shared_guest_budget() -> None:
    budget = session_module.get_guest_run_budget()
    for _ in range(GUEST_RUNS_PER_HOUR):
        assert budget.try_start()


def test_shared_guest_budget_blocks_live_runs_for_guests_only(monkeypatch, app):
    monkeypatch.setattr(analysis_module, "REPLAY_STEP_SECONDS", 0)
    use_up_the_shared_guest_budget()
    enter_as_guest(app)
    assert app.button(key="quick_start_run").disabled
    assert analysis_module.GUEST_BUDGET_USED in page_text(app)
    # A replay needs no AI call, so it still works.
    app.button(key="quick_start_replay").click().run()
    assert app.session_state["current_run"].result is not None
    # Operators are not affected by the guest budget.
    button(app, "Sign out").click().run()
    sign_in(app, "operator", OPERATOR_PASSWORD)
    assert not app.button(key="quick_start_run").disabled


def test_a_click_that_arrives_after_the_shared_budget_ran_out_starts_nothing(app):
    enter_as_guest(app)
    assert not app.button(key="quick_start_run").disabled
    use_up_the_shared_guest_budget()  # other guests took the last runs in the meantime
    run_first_sample(app)
    assert not app.exception
    assert "current_run" not in app.session_state
    assert app.session_state["auth"].live_runs_used == 0
    assert analysis_module.GUEST_BUDGET_USED in page_text(app)


def upload_and_run(app: AppTest, name: str, content: bytes) -> AppTest:
    """Upload a file in the side panel and press Run."""
    app.radio[0].set_value("Upload a log").run()
    app.file_uploader[0].set_value((name, content, "text/plain")).run()
    return button(app, "Run analysis").click().run()


def test_an_unreadable_upload_is_explained_and_costs_the_guest_nothing(app):
    enter_as_guest(app)
    upload_and_run(app, "notes.txt", b"backup started\ncopying 12 files\nall done\n")

    assert not app.exception
    result = app.session_state["current_run"].result
    assert result.error == UNRECOGNISED_LOG
    assert [error.value for error in app.error] == [UNRECOGNISED_LOG]
    assert result.slack is None  # no "all clear" message was prepared
    text = page_text(app)
    assert "No issues were found" not in text
    assert "This run did not finish, so there are no issues to show." in text
    assert "run did not finish" in text  # the hint below the empty top metrics
    # The run is given back: to the guest and to the budget that all guests share.
    assert app.session_state["auth"].live_runs_used == 0
    assert "3 of 3 live analyses left" in text
    budget = session_module.get_guest_run_budget()
    assert sum(budget.try_start() for _ in range(GUEST_RUNS_PER_HOUR + 1)) == GUEST_RUNS_PER_HOUR


def test_an_upload_in_an_unfamiliar_format_is_analysed_with_a_warning(monkeypatch, settings):
    answers = scripted_llm(first_severity="high").answers
    answers[0]["issues"] = answers[0]["issues"][:1]
    answers[0]["issues"][0]["group_ids"] = ["G1"]
    answers[1]["remediations"] = answers[1]["remediations"][:1]
    app = start_app(monkeypatch, settings)
    monkeypatch.setattr(session_module, "OpenRouterLLM", lambda settings: FakeLLM(*answers))
    clear_caches()
    app = AppTest.from_file(APP_FILE, default_timeout=30).run()
    enter_as_guest(app)
    log = (
        "Nov 24 08:00:01 host-1 app[77]: connection to db at 10.0.0.5 failed\n"
        "Nov 24 08:00:02 host-1 app[77]: disk error on /dev/sda\n"
        + "Nov 24 08:00:03 host-1 app[77]: request served\n"
        * 5
    )
    upload_and_run(app, "syslog.txt", log.encode())

    assert not app.exception
    result = app.session_state["current_run"].result
    assert result.error is None
    assert len(result.issues) == 1
    assert app.session_state["auth"].live_runs_used == 1  # a finished run is counted
    assert any("does not recognise the format of 5 of 7 lines" in w.value for w in app.warning)
    # The error group that the classifier left out is still shown to the user.
    assert "Errors that are not part of an issue (1 group)" in [e.label for e in app.expander]
    # The page says that sensitive values are masked, and how many were.
    text = page_text(app)
    assert MASKING_NOTICE in text
    assert "1 sensitive value masked before the AI saw this log (IP addresses: 1)." in text
    assert "10.0.0.5" not in text
    clear_caches()


def test_a_failed_ai_call_does_not_cost_the_guest_a_run(monkeypatch, settings):
    app = start_app(monkeypatch, settings)
    outage = LLMUnavailableError("The AI service did not respond. Please try again.")
    monkeypatch.setattr(session_module, "OpenRouterLLM", lambda settings: FakeLLM(outage))
    clear_caches()
    app = AppTest.from_file(APP_FILE, default_timeout=30).run()
    enter_as_guest(app)
    run_first_sample(app)

    assert not app.exception
    assert app.session_state["current_run"].result.error == outage.user_message
    assert app.session_state["auth"].live_runs_used == 0
    # The shared budget keeps its count: an AI call was attempted.
    budget = session_module.get_guest_run_budget()
    started = sum(budget.try_start() for _ in range(GUEST_RUNS_PER_HOUR))
    assert started == GUEST_RUNS_PER_HOUR - 1
    clear_caches()


def test_the_numbers_at_the_top_stay_filled_between_the_approval_and_the_last_steps(app):
    enter_as_guest(app)
    run_first_sample(app)
    drawn = []
    real_metrics_html = analysis_module.metrics_html

    def recorded(result):
        html = real_metrics_html(result)
        drawn.append(html)
        return html

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(analysis_module, "metrics_html", recorded)
        button(app, "Approve selected (dry run)").click().run()

    assert len(drawn) >= 2  # once while the last steps run, once with the final result
    for html in drawn:
        assert "359" in html  # the number of analysed lines is shown, not a dash
        assert "waiting for a run" not in html


def test_nothing_is_drawn_while_tickets_and_messages_are_being_sent(monkeypatch, app):
    """Streamlit can stop the script at any redraw; a step stopped half-way would send twice."""
    sending = {"now": False}
    drawn_while_sending = []
    real_advance = PipelineRunner.advance
    real_trace_html = analysis_module.trace_html

    def watched_advance(self, run_id):
        for row in real_advance(self, run_id):
            if row.agent in ("approval", "jira", "notifier"):
                sending["now"] = True
            yield row
        sending["now"] = False

    def watched_trace_html(rows):
        if sending["now"]:
            drawn_while_sending.append({key: row.status for key, row in rows.items()})
        return real_trace_html(rows)

    monkeypatch.setattr(PipelineRunner, "advance", watched_advance)
    monkeypatch.setattr(analysis_module, "trace_html", watched_trace_html)
    enter_as_guest(app)
    run_first_sample(app)
    button(app, "Approve selected (dry run)").click().run()

    assert not app.exception
    assert app.session_state["current_run"].result.slack is not None  # the run went to the end
    assert drawn_while_sending == []


# --- the app's code is replaced while sessions are open (a new deployment) ----------------


def test_a_session_from_before_an_update_starts_again_with_a_notice(app, monkeypatch):
    enter_as_guest(app)
    run_first_sample(app)
    assert "current_run" in app.session_state
    # The hosting platform loads the new code: this module gets a new version value.
    monkeypatch.setattr(session_module, "CODE_VERSION", "version-of-the-new-code")

    app.run()

    assert not app.exception
    assert app.session_state["auth"].role is None  # back on the landing screen
    assert "current_run" not in app.session_state
    assert "runner" not in app.session_state  # the old pipeline is gone
    assert any("was updated" in warning.value for warning in app.warning)
    # The notice is shown once, and the visitor can simply enter again.
    enter_as_guest(app)
    assert app.session_state["auth"].role is Role.GUEST
    assert not any("was updated" in warning.value for warning in app.warning)


def test_a_session_that_began_before_this_check_existed_starts_again_too(app):
    enter_as_guest(app)
    del app.session_state["code_version"]  # as left behind by code without the check

    app.run()

    assert app.session_state["auth"].role is None
    assert any("was updated" in warning.value for warning in app.warning)


def test_a_new_session_sees_no_update_notice(app):
    assert app.session_state["code_version"] == session_module.CODE_VERSION
    assert not app.warning


def test_shared_objects_are_rebuilt_after_they_were_forgotten():
    before = session_module.get_guest_run_budget()
    assert session_module.get_guest_run_budget() is before  # reused while the code is the same
    session_module.forget_shared_objects()
    assert session_module.get_guest_run_budget() is not before


def test_sign_out_returns_to_the_landing_screen_and_forgets_the_run(app):
    enter_as_guest(app)
    run_first_sample(app)
    button(app, "Sign out").click().run()
    assert app.session_state["auth"].role is None
    assert "current_run" not in app.session_state
    assert [item.label for item in app.button] == ["Continue as guest", "Sign in"]
    # The guest quota survives signing out and in again.
    enter_as_guest(app)
    assert app.session_state["auth"].live_runs_used == 1


# --- replay of a saved run ----------------------------------------------------------------


def test_replay_shows_a_saved_run_without_llm_calls_or_quota(monkeypatch, settings):
    monkeypatch.setattr(analysis_module, "REPLAY_STEP_SECONDS", 0)
    app = start_app(monkeypatch, settings)
    # Any LLM call would fail: this fake has no answers at all.
    monkeypatch.setattr(session_module, "OpenRouterLLM", lambda settings: FakeLLM())
    clear_caches()
    app = AppTest.from_file(APP_FILE, default_timeout=30).run()
    enter_as_guest(app)
    app.button(key="quick_start_replay").click().run()

    assert not app.exception
    run = app.session_state["current_run"]
    assert run.is_replay
    assert run.result is not None
    assert len(run.result.issues) >= 3
    assert app.session_state["auth"].live_runs_used == 0  # replays are free
    text = page_text(app)
    assert "Replay of a saved run" in text
    assert "replay" in text  # the badge next to the file name
    assert "3 of 3 live analyses left" in text
    assert stored(settings, IncidentRow) == []  # nothing is stored
    clear_caches()


def test_replay_is_still_possible_when_the_guest_quota_is_used_up(monkeypatch, app):
    monkeypatch.setattr(analysis_module, "REPLAY_STEP_SECONDS", 0)
    enter_as_guest(app)
    app.session_state["auth"].live_runs_used = auth.GUEST_MAX_LIVE_RUNS
    app.run()
    assert app.button(key="quick_start_run").disabled
    app.button(key="quick_start_replay").click().run()
    assert not app.exception
    assert app.session_state["current_run"].result is not None


def test_every_sample_can_be_replayed_from_the_side_panel(monkeypatch, app):
    monkeypatch.setattr(analysis_module, "REPLAY_STEP_SECONDS", 0)
    enter_as_guest(app)
    for index, sample in enumerate(SAMPLES):
        app.selectbox[0].select_index(index).run()
        button(app, "Replay saved run").click().run()
        assert not app.exception
        result = app.session_state["current_run"].result
        assert result is not None, sample.key
        assert result.source_name == sample.filename


# --- an operator run: real (mocked) calls, audit log and history ------------------------


@respx.mock
def test_operator_run_creates_ticket_posts_to_slack_and_is_saved_to_history(app, settings):
    respx.get(f"{JIRA_BASE}/rest/api/3/issue/createmeta/OPS/issuetypes").mock(
        return_value=httpx.Response(
            200, json={"issueTypes": [{"id": "1", "name": "Task", "subtask": False}]}
        )
    )
    create = respx.post(f"{JIRA_BASE}/rest/api/3/issue").mock(
        return_value=httpx.Response(201, json={"id": "10001", "key": "OPS-7", "self": "x"})
    )
    slack = respx.post(FAKE_ENV["SLACK_WEBHOOK_URL"]).mock(
        return_value=httpx.Response(200, text="ok")
    )
    sign_in(app, "operator", OPERATOR_PASSWORD)
    # Look at the (still empty) history first. The page remembers what it read for a
    # short time; the run below must show up all the same.
    open_history(app)
    assert "No incidents match yet" in page_text(app)
    app.segmented_control(key="page").set_value(PAGE_ANALYSE).run()
    run_first_sample(app)
    assert "becomes a real JIRA ticket in project OPS" in page_text(app)
    button(app, "Approve selected").click().run()

    assert not app.exception
    assert (create.call_count, slack.call_count) == (1, 1)
    result = app.session_state["current_run"].result
    assert result.jira_tickets[0].key == "OPS-7"
    text = page_text(app)
    assert "Saved to Past incidents" in text
    assert "OPS-7" in text
    assert [link.label for link in app.link_button] == ["Open OPS-7 in JIRA"]

    incidents = stored(settings, IncidentRow)
    assert [(row.source_name, row.actor_role, row.critical_count) for row in incidents] == [
        ("integration_platform.log", "operator", 1)
    ]
    actions = [row.action for row in stored(settings, AuditLogRow)]
    assert actions == ["sign_in_success", "ticket_approved", "jira_ticket_created", "slack_post"]

    # The stored incident shows up on the Past incidents page.
    open_history(app)
    assert not app.exception
    history = page_text(app)
    assert "Past incidents" in history
    assert "integration_platform.log" in history
    assert "1 incident(s)" in history


def test_history_answers_are_reused_for_a_short_time_and_failures_are_not(app, monkeypatch):
    reads = []
    real_list = session_module.Storage.list_incidents

    def counted_list(self, **options):
        reads.append(options)
        return real_list(self, **options) if len(reads) > 1 else None  # the first read fails

    monkeypatch.setattr(session_module.Storage, "list_incidents", counted_list)
    enter_as_guest(app)
    open_history(app)
    assert "not available right now" in page_text(app)
    app.run()  # the failure was not remembered: the database is asked again
    assert "No incidents match yet" in page_text(app)
    app.run()
    app.run()  # a good answer is reused
    assert len(reads) == 2


def test_guest_can_read_the_history_and_filter_it(app, settings):
    enter_as_guest(app)
    open_history(app)
    assert not app.exception
    assert "No incidents match yet" in page_text(app)
    app.selectbox[0].set_value("critical").run()
    assert not app.exception
    assert "No incidents match yet" in page_text(app)


def test_app_works_fully_without_a_database(monkeypatch):
    settings = make_settings(OPERATOR_PASSWORD_HASH=OPERATOR_HASH, DATABASE_URL=None)
    app = start_app(monkeypatch, settings, first_severity="high")
    sign_in(app, "operator", OPERATOR_PASSWORD)  # the audit write is silently skipped
    assert app.session_state["auth"].role is Role.OPERATOR
    with respx.mock:
        respx.post(FAKE_ENV["SLACK_WEBHOOK_URL"]).mock(return_value=httpx.Response(200, text="ok"))
        run_first_sample(app)
    assert not app.exception
    result = app.session_state["current_run"].result
    assert result is not None
    assert result.error is None
    assert "No database is connected" in page_text(app)
    open_history(app)
    assert not app.exception
    assert "not available right now" in page_text(app)
    clear_caches()


# --- robustness -------------------------------------------------------------------------


def test_missing_llm_configuration_disables_live_runs_but_not_the_app(monkeypatch):
    app = start_app(monkeypatch, make_settings(OPENROUTER_API_KEY=None))
    enter_as_guest(app)
    assert not app.exception
    assert app.button(key="quick_start_run").disabled
    assert "not configured" in page_text(app)
    clear_caches()


def test_an_unexpected_error_shows_a_friendly_message_not_a_stack_trace(app, monkeypatch):
    def broken() -> None:
        raise RuntimeError("internal detail that visitors must not see")

    monkeypatch.setattr("opspilot.ui.landing.render_try_it_panel", broken)
    app.run()
    assert not app.exception  # nothing escapes to Streamlit's own error box
    errors = [error.value for error in app.error]
    assert errors == ["Something went wrong on our side. Please reload the page and try again."]
    assert "internal detail" not in page_text(app)


# --- hostile text never becomes markup --------------------------------------------------

HOSTILE = (
    "<script>alert(1)</script><img src=x onerror=alert(2)> ![p](https://attacker.example/p.png)"
)


def hostile_llm() -> FakeLLM:
    """A fake LLM whose every text field carries script tags and a markdown image."""
    answers = scripted_llm().answers
    issues = answers[0]["issues"]
    for issue in issues:
        issue["title"] = f"{HOSTILE} title"
        issue["affected_service"] = f"{HOSTILE} service"
        issue["summary"] = f"{HOSTILE} summary"
    for fix in answers[1]["remediations"]:
        fix["root_cause_hypothesis"] = f"{HOSTILE} cause"
        fix["fix_steps"] = [f"{HOSTILE} step"]
        fix["rationale"] = f"{HOSTILE} rationale"
    answers[2] = {
        "title": f"{HOSTILE} runbook",
        "overview": f"{HOSTILE} overview",
        "sections": [{"heading": f"{HOSTILE} heading", "steps": [f"{HOSTILE} step"]}],
    }
    return FakeLLM(*answers)


def test_hostile_llm_text_is_shown_as_text_everywhere_on_the_page(monkeypatch, settings):
    app = start_app(monkeypatch, settings)
    monkeypatch.setattr(session_module, "OpenRouterLLM", lambda settings: hostile_llm())
    clear_caches()
    app = AppTest.from_file(APP_FILE, default_timeout=30).run()
    enter_as_guest(app)
    run_first_sample(app)
    pages = [app.html, app.markdown]  # at the approval gate ...
    button(app, "Approve selected (dry run)").click().run()
    pages += [app.html, app.markdown]  # ... and with the final results
    assert not app.exception

    html_bodies = [element.value for group in pages[::2] for element in group]
    markdown_bodies = [element.value for group in pages[1::2] for element in group]
    assert any("&lt;script&gt;" in body for body in html_bodies)  # the text is there, escaped
    for body in html_bodies + markdown_bodies:
        assert "<script" not in body
        assert "<img" not in body
    for body in markdown_bodies:  # the runbook: no image, and the address is inline code
        assert "![" not in body.replace("\\[", "")
        assert "](" not in body.replace("\\]", "")
    # Widget labels render markdown, so they must never carry model text.
    labels = [box.label for box in app.checkbox] + [item.label for item in app.button]
    labels += [tab.label for tab in app.tabs] + [item.label for item in app.expander]
    assert all("script" not in label and "attacker" not in label for label in labels)
    clear_caches()
