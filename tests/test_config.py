"""Tests for the typed settings module."""

from argon2 import PasswordHasher

from opspilot import config
from opspilot.config import ENV_KEYS, Settings, build_settings, load_settings
from tests.factories import FAKE_ENV, make_settings


def test_env_example_lists_exactly_the_supported_keys():
    lines = (config.PROJECT_ROOT / ".env.example").read_text().splitlines()
    keys = [line.split("=", 1)[0] for line in lines if line.strip()]
    values = [line.split("=", 1)[1] for line in lines if line.strip()]
    assert keys == list(ENV_KEYS)
    assert all(value == "" for value in values), ".env.example must not contain values"


def test_full_configuration_enables_every_integration():
    settings = make_settings()
    assert settings.problems == ()
    assert settings.llm_configured
    assert settings.slack_configured
    assert settings.jira_configured
    assert settings.database_configured
    assert settings.slack_channel_name == "#ops-alerts"  # "#" is added when missing


def test_empty_configuration_still_builds_settings():
    settings = build_settings({})
    assert settings == Settings()
    assert not settings.llm_configured
    assert not settings.slack_configured
    assert not settings.jira_configured
    assert not settings.operator_sign_in_configured
    assert not settings.database_configured


def test_blank_and_whitespace_values_count_as_missing():
    settings = make_settings(SLACK_WEBHOOK_URL="   ", JIRA_API_TOKEN="")
    assert not settings.slack_configured
    assert not settings.jira_configured
    assert settings.problems == ()


def test_invalid_value_disables_only_its_integration_and_is_not_echoed():
    bad_url = "http://evil.example/steal"
    settings = make_settings(SLACK_WEBHOOK_URL=bad_url)
    assert not settings.slack_configured
    assert settings.jira_configured  # other integrations are unaffected
    assert len(settings.problems) == 1
    assert "SLACK_WEBHOOK_URL" in settings.problems[0]
    assert bad_url not in settings.problems[0]


def test_each_format_check_rejects_bad_values():
    bad_values = {
        "OPENROUTER_MODEL": "no-slash",
        "OPENROUTER_FALLBACK_MODEL": "has space/model",
        "JIRA_BASE_URL": "http://example-team.atlassian.net",
        "JIRA_EMAIL": "not-an-email",
        "JIRA_PROJECT_KEY": "ops",
        "OPERATOR_PASSWORD_HASH": "plain-text-password",
        "DATABASE_URL": "mysql://user:pw@host/db",
    }
    for key, value in bad_values.items():
        settings = make_settings(**{key: value})
        assert any(problem.startswith(key) for problem in settings.problems), key
        assert all(value not in problem for problem in settings.problems), key


def test_api_key_without_model_is_reported():
    settings = make_settings(OPENROUTER_MODEL=None)
    assert not settings.llm_configured
    assert any("OPENROUTER_MODEL" in problem for problem in settings.problems)


def test_jira_needs_all_four_values():
    for key in ("JIRA_BASE_URL", "JIRA_EMAIL", "JIRA_API_TOKEN", "JIRA_PROJECT_KEY"):
        assert not make_settings(**{key: None}).jira_configured


def test_operator_sign_in_needs_username_and_hash():
    argon2_hash = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash("test-password")
    assert make_settings(OPERATOR_PASSWORD_HASH=argon2_hash).operator_sign_in_configured
    assert not make_settings().operator_sign_in_configured  # the factory sets no hash
    without_user = make_settings(OPERATOR_PASSWORD_HASH=argon2_hash, OPERATOR_USERNAME=None)
    assert not without_user.operator_sign_in_configured


def test_surrounding_quotes_are_removed():
    settings = make_settings(JIRA_PROJECT_KEY="'OPS'", SLACK_CHANNEL_NAME='"alerts"')
    assert settings.jira_project_key == "OPS"
    assert settings.slack_channel_name == "#alerts"


def test_jira_base_url_loses_trailing_slash():
    settings = make_settings(JIRA_BASE_URL="https://example-team.atlassian.net/")
    assert settings.jira_base_url == "https://example-team.atlassian.net"


def test_secrets_are_hidden_when_settings_are_printed():
    settings = make_settings()
    text = f"{settings!r} {settings}"
    for key in config.SECRET_KEYS:
        if key in FAKE_ENV:
            assert FAKE_ENV[key] not in text, key
    assert set(settings.secret_values()) == {
        FAKE_ENV[key] for key in config.SECRET_KEYS if key in FAKE_ENV
    }


def test_settings_cannot_be_changed_after_loading():
    settings = make_settings()
    try:
        settings.jira_project_key = "HACK"
    except Exception as error:  # pydantic raises a ValidationError for frozen models
        assert "frozen" in str(error).lower()
    else:
        raise AssertionError("settings should be read-only")


def test_load_settings_reads_environment_and_env_wins_over_streamlit(monkeypatch):
    monkeypatch.setattr(config, "load_dotenv", lambda *args, **kwargs: None)
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("JIRA_PROJECT_KEY", "ENVKEY")
    monkeypatch.setattr(
        config,
        "read_streamlit_secrets",
        lambda: {"JIRA_PROJECT_KEY": "STKEY", "SLACK_CHANNEL_NAME": "from-streamlit"},
    )
    without_streamlit = load_settings()
    assert without_streamlit.jira_project_key == "ENVKEY"
    assert without_streamlit.slack_channel_name is None
    with_streamlit = load_settings(use_streamlit_secrets=True)
    assert with_streamlit.jira_project_key == "ENVKEY"  # the real environment wins
    assert with_streamlit.slack_channel_name == "#from-streamlit"


def test_read_streamlit_secrets_returns_empty_dict_without_secrets_file():
    # Outside Streamlit Cloud there is no secrets file; this must not raise.
    assert isinstance(config.read_streamlit_secrets(), dict)


def test_damaged_password_hash_is_rejected_at_startup():
    good = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash("test-password")
    for damaged in (good[:40], "$argon2id$not-a-real-hash", "$argon2id$v=19$m=8,t=1,p=1$$"):
        settings = make_settings(OPERATOR_PASSWORD_HASH=damaged)
        assert not settings.operator_sign_in_configured, damaged
        assert any(problem.startswith("OPERATOR_PASSWORD_HASH") for problem in settings.problems)
