"""Tests for the check_setup.py command-line script.

Everything here runs offline. A check that would contact a real service either
stops before it gets that far (the settings say "not configured") or is
replaced by a fake.
"""

import logging

import pytest

import check_setup
from opspilot.errors import LLMUnavailableError
from opspilot.integrations.http import CheckResult
from tests.factories import FAKE_ENV, make_settings

PRIMARY_MODEL = FAKE_ENV["OPENROUTER_MODEL"]
FALLBACK_MODEL = FAKE_ENV["OPENROUTER_FALLBACK_MODEL"]

# What ``run_checks`` returns, for the tests of ``main``.
ALL_PASSED = [
    ("Configuration", CheckResult(True, "all good")),
    ("Database", CheckResult(True, "all good")),
]
ONE_FAILED = [
    ("Configuration", CheckResult(True, "all good")),
    ("Database", CheckResult(False, "could not connect")),
]


def passing(settings) -> CheckResult:
    """A fake check that passes."""
    return CheckResult(True, "all good")


def failing(settings) -> CheckResult:
    """A fake check that fails in the normal way."""
    return CheckResult(False, "not configured")


def crashing(settings) -> CheckResult:
    """A fake check with a bug: it raises instead of returning a result."""
    raise RuntimeError("error text that could contain a secret")


def replace_checks(
    monkeypatch,
    *,
    configuration=passing,
    openrouter=passing,
    slack=passing,
    jira=passing,
    database=passing,
    live_slack=passing,
    live_jira=passing,
) -> None:
    """Replace every check that ``run_checks`` knows by a fake (one that passes by default)."""
    monkeypatch.setattr(check_setup, "check_configuration", configuration)
    monkeypatch.setattr(check_setup, "check_openrouter", openrouter)
    monkeypatch.setattr(check_setup.slack, "check_connection", slack)
    monkeypatch.setattr(check_setup.jira, "check_connection", jira)
    monkeypatch.setattr(check_setup, "check_database", database)
    monkeypatch.setattr(check_setup, "live_slack_post", live_slack)
    monkeypatch.setattr(check_setup, "live_jira_ticket", live_jira)


def use_fake_models(monkeypatch, broken: tuple[str, ...] = ()) -> list[str]:
    """Replace the LLM client by a fake and return the list of models that get asked.

    Args:
        monkeypatch: the pytest fixture that undoes the replacement after the test.
        broken: the models that do not answer.
    """
    asked: list[str] = []

    class FakeModelClient:
        def __init__(self, settings):
            # Every model is tested on its own: no fallback that could step in.
            assert settings.openrouter_fallback_model is None
            self.model = settings.openrouter_model

        def generate(self, *, system, user, schema):
            asked.append(self.model)
            if self.model in broken:
                raise LLMUnavailableError("The AI service did not respond.")
            return schema(ok=True)

    monkeypatch.setattr(check_setup, "OpenRouterLLM", FakeModelClient)
    return asked


@pytest.fixture
def no_model_call(monkeypatch) -> None:
    """Fail the test if the check tries to talk to a model."""

    def refuse(settings):
        raise AssertionError("the check must not call a model here")

    monkeypatch.setattr(check_setup, "OpenRouterLLM", refuse)


def run_main(monkeypatch, results, arguments: list[str]) -> dict:
    """Run ``check_setup.main`` with fake settings and the given check results.

    Returns:
        The exit code as "exit_code", the flag that ``run_checks`` received as
        "live", and what the logging set-up received as "secrets" and "level".
    """
    recorded = {}

    def fake_run_checks(settings, *, live):
        recorded["live"] = live
        return results

    def fake_configure_logging(secrets, level):
        recorded["secrets"] = secrets
        recorded["level"] = level

    monkeypatch.setattr(check_setup, "load_settings", make_settings)
    monkeypatch.setattr(check_setup, "run_checks", fake_run_checks)
    # The real function would change the logging of the whole test run.
    monkeypatch.setattr(check_setup, "configure_logging", fake_configure_logging)
    recorded["exit_code"] = check_setup.main(arguments)
    return recorded


# --------------------------------------------------------------------------
# check_configuration
# --------------------------------------------------------------------------


def test_configuration_check_passes_for_valid_settings():
    result = check_setup.check_configuration(make_settings())
    assert result.ok
    assert result.detail


def test_configuration_check_names_every_problem_but_never_the_value():
    bad_webhook = "http://evil.example/steal"
    bad_project_key = "not a project key"
    settings = make_settings(SLACK_WEBHOOK_URL=bad_webhook, JIRA_PROJECT_KEY=bad_project_key)
    result = check_setup.check_configuration(settings)
    assert not result.ok
    assert "SLACK_WEBHOOK_URL" in result.detail
    assert "JIRA_PROJECT_KEY" in result.detail
    assert bad_webhook not in result.detail
    assert bad_project_key not in result.detail


# --------------------------------------------------------------------------
# check_openrouter
# --------------------------------------------------------------------------


@pytest.mark.parametrize("missing", ["OPENROUTER_API_KEY", "OPENROUTER_MODEL"])
def test_openrouter_check_fails_when_it_is_not_configured(no_model_call, missing):
    result = check_setup.check_openrouter(make_settings(**{missing: None}))
    assert not result.ok
    assert "not configured" in result.detail
    assert "OPENROUTER_API_KEY" in result.detail  # says which settings are needed
    assert "OPENROUTER_MODEL" in result.detail


def test_openrouter_check_fails_when_the_fallback_model_is_missing(no_model_call):
    result = check_setup.check_openrouter(make_settings(OPENROUTER_FALLBACK_MODEL=None))
    assert not result.ok
    assert "OPENROUTER_FALLBACK_MODEL" in result.detail


def test_openrouter_check_asks_the_primary_and_the_fallback_model(monkeypatch):
    asked = use_fake_models(monkeypatch)
    result = check_setup.check_openrouter(make_settings())
    assert result.ok
    assert asked == [PRIMARY_MODEL, FALLBACK_MODEL]
    assert PRIMARY_MODEL in result.detail
    assert FALLBACK_MODEL in result.detail


@pytest.mark.parametrize(
    ("broken_model", "label"), [(PRIMARY_MODEL, "primary"), (FALLBACK_MODEL, "fallback")]
)
def test_openrouter_check_names_the_model_that_did_not_answer(monkeypatch, broken_model, label):
    # The fallback case shows that a working primary model cannot hide a broken fallback.
    use_fake_models(monkeypatch, broken=(broken_model,))
    result = check_setup.check_openrouter(make_settings())
    assert not result.ok
    assert f"{label} model {broken_model}" in result.detail
    assert FAKE_ENV["OPENROUTER_API_KEY"] not in result.detail


# --------------------------------------------------------------------------
# check_database
# --------------------------------------------------------------------------


def test_database_check_fails_when_no_database_is_configured():
    result = check_setup.check_database(make_settings(DATABASE_URL=None))
    assert not result.ok
    assert "not configured" in result.detail
    assert "DATABASE_URL" in result.detail


def test_database_check_says_when_the_address_is_set_but_cannot_be_used():
    address = "postgresql://app_user:fake-password@db.example.test:not-a-port/appdb"
    result = check_setup.check_database(make_settings(DATABASE_URL=address))
    assert not result.ok
    assert "is set, but it is not a usable database address" in result.detail
    assert "fake-password" not in result.detail
    assert "db.example.test" not in result.detail


@pytest.mark.parametrize(
    ("answers", "has_tables", "expected_ok", "expected_detail"),
    [
        (False, False, False, "could not connect"),
        (True, False, False, "tables are missing"),
        (True, True, True, "tables are present"),
    ],
    ids=["database does not answer", "tables are missing", "everything is ready"],
)
def test_database_check_tells_the_three_states_of_a_database_apart(
    monkeypatch, answers, has_tables, expected_ok, expected_detail
):
    class FakeStorage:
        def __init__(self, engine):
            pass

        def ping(self):
            return answers

        def list_incidents(self, *, page_size):
            # The real storage returns None when the query fails (no tables).
            return "one page of incidents" if has_tables else None

    monkeypatch.setattr(check_setup, "get_engine", lambda settings: "a fake engine")
    monkeypatch.setattr(check_setup, "Storage", FakeStorage)
    result = check_setup.check_database(make_settings())
    assert result.ok is expected_ok
    assert expected_detail in result.detail
    assert FAKE_ENV["DATABASE_URL"] not in result.detail


# --------------------------------------------------------------------------
# run_checks
# --------------------------------------------------------------------------


def test_run_checks_reports_a_crash_as_a_failed_check_and_runs_the_rest(monkeypatch, capsys):
    # The two live checks crash here as well: a normal run must not start them.
    replace_checks(
        monkeypatch, openrouter=failing, slack=crashing, live_slack=crashing, live_jira=crashing
    )
    results = check_setup.run_checks(make_settings(), live=False)
    assert results == [
        ("Configuration", CheckResult(True, "all good")),
        ("OpenRouter", CheckResult(False, "not configured")),
        ("Slack", CheckResult(False, "check crashed (RuntimeError)")),
        ("JIRA", CheckResult(True, "all good")),  # the checks after the crash still ran
        ("Database", CheckResult(True, "all good")),
    ]
    printed = capsys.readouterr().out
    verdicts = [line.split()[0] for line in printed.splitlines()]
    assert verdicts == ["[PASS]", "[FAIL]", "[FAIL]", "[PASS]", "[PASS]"]
    # Only the type of the error is shown, because its text could contain a secret.
    assert "error text" not in printed


def test_live_run_adds_the_slack_post_and_the_jira_ticket(monkeypatch):
    replace_checks(monkeypatch, live_jira=failing)
    results = check_setup.run_checks(make_settings(), live=True)
    assert [name for name, _ in results] == [
        "Configuration",
        "OpenRouter",
        "Slack",
        "JIRA",
        "Database",
        "Slack (live post)",
        "JIRA (live ticket)",
    ]
    assert results[-1] == ("JIRA (live ticket)", CheckResult(False, "not configured"))


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------


def test_main_returns_0_when_every_check_passed(monkeypatch, capsys):
    assert run_main(monkeypatch, ALL_PASSED, [])["exit_code"] == 0
    assert "All checks passed." in capsys.readouterr().out


def test_main_returns_1_when_a_check_failed(monkeypatch, capsys):
    assert run_main(monkeypatch, ONE_FAILED, [])["exit_code"] == 1
    assert "1 check(s) failed." in capsys.readouterr().out


def test_main_only_runs_the_live_checks_when_asked(monkeypatch, capsys):
    assert run_main(monkeypatch, ALL_PASSED, [])["live"] is False
    assert "LIVE" not in capsys.readouterr().out
    assert run_main(monkeypatch, ALL_PASSED, ["--live"])["live"] is True
    assert "LIVE" in capsys.readouterr().out  # the user is told what a live run does


def test_main_hands_the_secrets_to_the_logging_setup(monkeypatch):
    recorded = run_main(monkeypatch, ALL_PASSED, [])
    # The log formatter masks these values, should one ever end up in a log line.
    assert recorded["secrets"] == make_settings().secret_values()
    assert recorded["level"] == logging.ERROR  # so the PASS and FAIL lines stay readable
