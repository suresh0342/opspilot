"""Typed application settings, loaded and validated once at startup.

Where values come from (highest priority first):

1. real environment variables,
2. a local ``.env`` file in the project folder (development),
3. Streamlit secrets (when deployed on Streamlit Community Cloud).

The same key names are used everywhere. Every integration is optional: if its
keys are missing or malformed the app still starts and that integration runs in
dry-run mode. Problems are collected in ``Settings.problems`` as safe messages
that never contain the offending value.
"""

import os
import re
from collections.abc import Callable, Mapping
from pathlib import Path

from argon2 import extract_parameters
from argon2.exceptions import InvalidHashError
from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, SecretStr

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# The complete list of supported keys (the same list as in .env.example).
ENV_KEYS: tuple[str, ...] = (
    "OPENROUTER_API_KEY",
    "OPENROUTER_MODEL",
    "OPENROUTER_FALLBACK_MODEL",
    "SLACK_WEBHOOK_URL",
    "SLACK_CHANNEL_NAME",
    "JIRA_BASE_URL",
    "JIRA_EMAIL",
    "JIRA_API_TOKEN",
    "JIRA_PROJECT_KEY",
    "OPERATOR_USERNAME",
    "OPERATOR_PASSWORD_HASH",
    "DATABASE_URL",
)

# Keys whose values are secrets. They are stored as ``SecretStr`` so that they
# show up as '**********' if a settings object is ever printed or logged.
SECRET_KEYS: frozenset[str] = frozenset(
    {
        "OPENROUTER_API_KEY",
        "SLACK_WEBHOOK_URL",
        "JIRA_API_TOKEN",
        "OPERATOR_PASSWORD_HASH",
        "DATABASE_URL",
    }
)

OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"

_MODEL_SLUG = re.compile(r"^[\w.-]+/[\w.:-]+$")
_JIRA_PROJECT_KEY = re.compile(r"^[A-Z][A-Z0-9_]{1,9}$")
_DATABASE_SCHEMES = ("postgresql://", "postgres://", "postgresql+psycopg://", "sqlite://")
# The smallest salt and hash sizes accepted for the stored operator password hash.
_MIN_SALT_BYTES = 8
_MIN_HASH_BYTES = 16
# The lowest argon2 cost accepted for that hash: the minimum OWASP recommends
# for argon2id (19 MiB of memory, 2 passes, 1 thread). Each of the three values
# has to reach its minimum. A cheaper hash would let somebody who gets hold of
# it try out passwords much faster. Hashes made with make_password_hash.py are
# far above all three values (64 MiB, 3 passes, 4 threads).
MIN_HASH_MEMORY_KIB = 19456
MIN_HASH_TIME_COST = 2
MIN_HASH_PARALLELISM = 1
# The highest cost accepted (256 MiB of memory, 10 passes, 16 threads). Every
# sign-in attempt costs as much as the stored hash asks for, also an attempt
# with a wrong username. A hash with a huge cost would therefore let anybody
# keep a small server busy or use up its memory.
MAX_HASH_MEMORY_KIB = 262144
MAX_HASH_TIME_COST = 10
MAX_HASH_PARALLELISM = 16


class Settings(BaseModel):
    """All configuration values. Missing values are ``None``."""

    model_config = ConfigDict(frozen=True)

    openrouter_api_key: SecretStr | None = None
    openrouter_model: str | None = None
    openrouter_fallback_model: str | None = None
    slack_webhook_url: SecretStr | None = None
    slack_channel_name: str | None = None
    jira_base_url: str | None = None
    jira_email: str | None = None
    jira_api_token: SecretStr | None = None
    jira_project_key: str | None = None
    operator_username: str | None = None
    operator_password_hash: SecretStr | None = None
    database_url: SecretStr | None = None
    # Human-readable configuration problems found while loading (never contain values).
    problems: tuple[str, ...] = ()

    @property
    def llm_configured(self) -> bool:
        """True when live LLM analysis is possible."""
        return self.openrouter_api_key is not None and self.openrouter_model is not None

    @property
    def slack_configured(self) -> bool:
        """True when a Slack webhook is available."""
        return self.slack_webhook_url is not None

    @property
    def jira_configured(self) -> bool:
        """True when all four JIRA values are available."""
        return all(
            value is not None
            for value in (
                self.jira_base_url,
                self.jira_email,
                self.jira_api_token,
                self.jira_project_key,
            )
        )

    @property
    def operator_sign_in_configured(self) -> bool:
        """True when an operator account (username and password hash) is set up."""
        return self.operator_username is not None and self.operator_password_hash is not None

    @property
    def database_configured(self) -> bool:
        """True when a database URL is available."""
        return self.database_url is not None

    def secret_values(self) -> list[str]:
        """Return the raw secret values so the logger can redact them."""
        secrets = (
            self.openrouter_api_key,
            self.slack_webhook_url,
            self.jira_api_token,
            self.operator_password_hash,
            self.database_url,
        )
        return [secret.get_secret_value() for secret in secrets if secret is not None]


# --------------------------------------------------------------------------
# Per-key validation. Each check returns the cleaned value or raises
# ValueError with a message that is safe to show (it never repeats the value).
# --------------------------------------------------------------------------


def _check_model_slug(value: str) -> str:
    if not _MODEL_SLUG.match(value):
        raise ValueError("must look like 'provider/model-name'")
    return value


def _check_slack_webhook(value: str) -> str:
    if not value.startswith("https://hooks.slack.com/"):
        raise ValueError("must start with https://hooks.slack.com/")
    return value


def _check_channel_name(value: str) -> str:
    return value if value.startswith("#") else f"#{value}"


def _check_jira_base_url(value: str) -> str:
    if not value.startswith("https://") or " " in value:
        raise ValueError("must be an https:// URL")
    return value.rstrip("/")


def _check_email(value: str) -> str:
    if "@" not in value or " " in value:
        raise ValueError("must be an email address")
    return value


def _check_jira_project_key(value: str) -> str:
    if not _JIRA_PROJECT_KEY.match(value):
        raise ValueError("must be a JIRA project key such as OPS")
    return value


def _check_password_hash(value: str) -> str:
    message = "must be an argon2id hash made with make_password_hash.py"
    if not value.startswith("$argon2id$"):
        raise ValueError(message)
    try:
        # Parses the whole hash, so a cut-off or damaged value is caught at startup
        # instead of making every sign-in fail later.
        parameters = extract_parameters(value)
    except InvalidHashError:
        raise ValueError(message) from None
    if parameters.salt_len < _MIN_SALT_BYTES or parameters.hash_len < _MIN_HASH_BYTES:
        raise ValueError(message)
    if (
        parameters.memory_cost < MIN_HASH_MEMORY_KIB
        or parameters.time_cost < MIN_HASH_TIME_COST
        or parameters.parallelism < MIN_HASH_PARALLELISM
    ):
        # Complete, but made with too little cost (see MIN_HASH_MEMORY_KIB).
        raise ValueError(f"{message} (this one is too weak: its cost is below the minimum)")
    if (
        parameters.memory_cost > MAX_HASH_MEMORY_KIB
        or parameters.time_cost > MAX_HASH_TIME_COST
        or parameters.parallelism > MAX_HASH_PARALLELISM
    ):
        # Complete, but checking it would cost too much (see MAX_HASH_MEMORY_KIB).
        raise ValueError(f"{message} (this one is too costly: its cost is above the maximum)")
    return value


def _check_database_url(value: str) -> str:
    if not value.startswith(_DATABASE_SCHEMES):
        raise ValueError("must be a postgresql:// (or sqlite://) URL")
    return value


_CHECKS: dict[str, Callable[[str], str]] = {
    "OPENROUTER_MODEL": _check_model_slug,
    "OPENROUTER_FALLBACK_MODEL": _check_model_slug,
    "SLACK_WEBHOOK_URL": _check_slack_webhook,
    "SLACK_CHANNEL_NAME": _check_channel_name,
    "JIRA_BASE_URL": _check_jira_base_url,
    "JIRA_EMAIL": _check_email,
    "JIRA_PROJECT_KEY": _check_jira_project_key,
    "OPERATOR_PASSWORD_HASH": _check_password_hash,
    "DATABASE_URL": _check_database_url,
}


def _strip_quotes(value: str) -> str:
    """Remove one pair of matching quotes (some tools pass .env quotes through)."""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value


def read_streamlit_secrets() -> dict[str, str]:
    """Return the supported keys found in Streamlit secrets, or ``{}``.

    Streamlit is imported lazily so command-line tools do not need it, and any
    error (for example no secrets file) simply means "no Streamlit secrets".
    """
    try:
        import streamlit as st

        return {key: str(st.secrets[key]) for key in ENV_KEYS if key in st.secrets}
    except Exception:
        return {}


def build_settings(raw: Mapping[str, str | None]) -> Settings:
    """Validate raw key/value pairs and build a ``Settings`` object.

    A malformed value disables only its own integration: the value is dropped
    and a safe message is added to ``problems``. This function never raises
    for bad configuration, so the app can always start.
    """
    values: dict[str, str | SecretStr] = {}
    problems: list[str] = []
    for key in ENV_KEYS:
        value = _strip_quotes((raw.get(key) or "").strip())
        if not value:
            continue
        check = _CHECKS.get(key)
        if check is not None:
            try:
                value = check(value)
            except ValueError as error:
                problems.append(f"{key} is set but invalid: {error}.")
                continue
        values[key.lower()] = SecretStr(value) if key in SECRET_KEYS else value

    if values.get("openrouter_api_key") and not values.get("openrouter_model"):
        problems.append("OPENROUTER_API_KEY is set but OPENROUTER_MODEL is missing.")
    return Settings(**values, problems=tuple(problems))


def load_settings(*, use_streamlit_secrets: bool = False) -> Settings:
    """Load settings from the environment, ``.env`` and (optionally) Streamlit secrets.

    Args:
        use_streamlit_secrets: set to True by the Streamlit app so that secrets
            pasted into Streamlit Community Cloud are picked up.
    """
    # load_dotenv never overrides variables that are already set in the real environment.
    load_dotenv(PROJECT_ROOT / ".env")
    streamlit_secrets = read_streamlit_secrets() if use_streamlit_secrets else {}
    raw = {key: os.environ.get(key) or streamlit_secrets.get(key) for key in ENV_KEYS}
    return build_settings(raw)
