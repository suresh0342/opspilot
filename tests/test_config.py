"""Tests for the typed settings module."""

from argon2 import PasswordHasher, extract_parameters

from opspilot import config
from opspilot.auth import hash_password
from opspilot.config import (
    ENV_KEYS,
    MAX_HASH_MEMORY_KIB,
    MAX_HASH_PARALLELISM,
    MAX_HASH_TIME_COST,
    MIN_HASH_MEMORY_KIB,
    MIN_HASH_PARALLELISM,
    MIN_HASH_TIME_COST,
    Settings,
    build_settings,
    load_settings,
)
from tests.factories import FAKE_ENV, make_password_hash, make_settings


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
    argon2_hash = make_password_hash("test-password")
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
    good = make_password_hash("test-password")
    without_salt_and_hash = good.rsplit("$", 2)[0] + "$$"  # only the settings are left
    for damaged in (good[:40], "$argon2id$not-a-real-hash", without_salt_and_hash):
        settings = make_settings(OPERATOR_PASSWORD_HASH=damaged)
        assert not settings.operator_sign_in_configured, damaged
        assert any(problem.startswith("OPERATOR_PASSWORD_HASH") for problem in settings.problems)
        # Refused because it is damaged, not because of its cost.
        assert not any("too weak" in problem for problem in settings.problems)


def test_minimum_cost_of_the_password_hash_is_the_owasp_minimum_for_argon2id():
    # 19 MiB of memory, 2 passes over it, 1 thread.
    assert (MIN_HASH_MEMORY_KIB, MIN_HASH_TIME_COST, MIN_HASH_PARALLELISM) == (19456, 2, 1)


def test_password_hash_with_exactly_the_minimum_cost_is_accepted():
    settings = make_settings(OPERATOR_PASSWORD_HASH=make_password_hash("test-password"))
    assert settings.operator_sign_in_configured
    assert settings.problems == ()


def test_password_hash_below_the_minimum_cost_is_rejected_at_startup():
    def hash_with_cost(memory_kib: int, time_cost: int) -> str:
        hasher = PasswordHasher(time_cost=time_cost, memory_cost=memory_kib, parallelism=1)
        return hasher.hash("test-password")

    good = make_password_hash("test-password")
    weak_hashes = {
        "trivial cost": hash_with_cost(memory_kib=8, time_cost=1),
        "one KiB too little memory": hash_with_cost(MIN_HASH_MEMORY_KIB - 1, MIN_HASH_TIME_COST),
        "one pass too few": hash_with_cost(MIN_HASH_MEMORY_KIB, MIN_HASH_TIME_COST - 1),
        # argon2 never makes a hash without a thread, so a good hash is edited by hand.
        "no thread": good.replace(f",p={MIN_HASH_PARALLELISM}$", ",p=0$"),
    }
    assert weak_hashes["no thread"] != good
    for name, weak_hash in weak_hashes.items():
        settings = make_settings(OPERATOR_PASSWORD_HASH=weak_hash)
        assert not settings.operator_sign_in_configured, name
        assert settings.jira_configured, name  # other integrations are unaffected
        assert len(settings.problems) == 1, name
        problem = settings.problems[0]
        assert problem.startswith("OPERATOR_PASSWORD_HASH"), name
        assert "too weak" in problem, name
        assert "make_password_hash.py" in problem, name  # says how to fix it ...
        assert weak_hash not in problem, name  # ... and never repeats the value
        assert "$argon2" not in problem, name


def test_password_hash_above_the_maximum_cost_is_rejected_at_startup():
    # Making such a hash would be slow, so a good hash is edited by hand. Only
    # the settings inside the text are read at startup.
    good = make_password_hash("test-password")
    cost = f"m={MIN_HASH_MEMORY_KIB},t={MIN_HASH_TIME_COST},p={MIN_HASH_PARALLELISM}$"
    assert cost in good
    costly_hashes = {
        "too much memory": good.replace(cost, f"m={MAX_HASH_MEMORY_KIB + 1},t=2,p=1$"),
        "too many passes": good.replace(cost, f"m=19456,t={MAX_HASH_TIME_COST + 1},p=1$"),
        "too many threads": good.replace(cost, f"m=19456,t=2,p={MAX_HASH_PARALLELISM + 1}$"),
    }
    for name, costly_hash in costly_hashes.items():
        settings = make_settings(OPERATOR_PASSWORD_HASH=costly_hash)
        assert not settings.operator_sign_in_configured, name
        assert len(settings.problems) == 1, name
        assert "too costly" in settings.problems[0], name
        assert "$argon2" not in settings.problems[0], name  # the value is never repeated

    at_the_maximum = good.replace(
        cost, f"m={MAX_HASH_MEMORY_KIB},t={MAX_HASH_TIME_COST},p={MAX_HASH_PARALLELISM}$"
    )
    assert make_settings(OPERATOR_PASSWORD_HASH=at_the_maximum).operator_sign_in_configured


def test_hashes_from_the_hash_tool_are_inside_the_accepted_cost_range():
    parameters = extract_parameters(hash_password("test-password-for-the-range"))
    assert MIN_HASH_MEMORY_KIB <= parameters.memory_cost <= MAX_HASH_MEMORY_KIB
    assert MIN_HASH_TIME_COST <= parameters.time_cost <= MAX_HASH_TIME_COST
    assert MIN_HASH_PARALLELISM <= parameters.parallelism <= MAX_HASH_PARALLELISM
