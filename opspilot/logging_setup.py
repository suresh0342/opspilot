"""Structured (JSON) application logging with secret redaction.

Rules followed by the whole app:

* Log *events* with small facts (counts, durations, IDs), never raw log file
  content and never request or response bodies.
* Every log line passes through ``redact`` before it is written, so a secret
  that slips into a message (for example inside an exception text that
  contains a webhook URL) is masked.

Usage::

    logger = get_logger(__name__)
    log_event(logger, "run_finished", run_id=run_id, issues=4, duration_ms=5120)
"""

import json
import logging
import re
import sys
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

REDACTED = "[REDACTED]"
ROOT_LOGGER_NAME = "opspilot"

# Patterns that look like secrets, masked even if the value is not in our settings.
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"sk-or-[A-Za-z0-9_-]{8,}"),  # OpenRouter API keys
    re.compile(r"sk-[A-Za-z0-9]{20,}"),  # other OpenAI-style API keys
    re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+"),  # Slack webhooks
    re.compile(r"ATATT[A-Za-z0-9_\-=.]{10,}"),  # Atlassian API tokens
    re.compile(r"\$argon2(?:id|i|d)\$[^\s'\"]+"),  # password hashes
    re.compile(r"(?i)\b(?:basic|bearer)\s+[A-Za-z0-9+/=._~-]{8,}"),  # Authorization values
)
# user:password@ inside any URL, for example a database URL.
_URL_CREDENTIALS = re.compile(r"(?P<scheme>[a-z][a-z0-9+.-]*://)[^/\s:@]+:[^@\s]+@")


def redact(text: str, secrets: Iterable[str] = ()) -> str:
    """Mask known secret values and anything that looks like a secret in ``text``."""
    for secret in secrets:
        if secret:
            text = text.replace(secret, REDACTED)
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(REDACTED, text)
    return _URL_CREDENTIALS.sub(rf"\g<scheme>{REDACTED}@", text)


class JsonFormatter(logging.Formatter):
    """Write each log record as one line of JSON, with secrets masked."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        """Remember the secret values that must never appear in the output."""
        super().__init__()
        # Longest first, so a secret that contains another secret is masked completely.
        self._secrets = sorted({s for s in secrets if s}, key=len, reverse=True)

    def format(self, record: logging.LogRecord) -> str:
        """Turn a log record into a redacted JSON string."""
        entry: dict[str, Any] = {
            "time": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="seconds"),
            "level": record.levelname,
            "logger": record.name,
            "event": record.getMessage(),
        }
        # ``log_event`` puts its keyword arguments here.
        entry.update(getattr(record, "fields", {}))
        if record.exc_info and record.exc_info[0] is not None:
            # Only the exception type: messages may contain data we must not log.
            entry["error_type"] = record.exc_info[0].__name__
        return redact(json.dumps(entry, default=str), self._secrets)


def configure_logging(secrets: Iterable[str] = (), level: int = logging.INFO) -> None:
    """Send all ``opspilot.*`` logs to stderr as redacted JSON.

    Safe to call more than once (Streamlit re-runs the script on every
    interaction): the previous handler is replaced, not duplicated.
    """
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonFormatter(secrets))
    logger = logging.getLogger(ROOT_LOGGER_NAME)
    logger.handlers = [handler]
    logger.setLevel(level)
    logger.propagate = False


def get_logger(name: str) -> logging.Logger:
    """Return a logger below the ``opspilot`` root logger."""
    if name == ROOT_LOGGER_NAME or name.startswith(f"{ROOT_LOGGER_NAME}."):
        return logging.getLogger(name)
    return logging.getLogger(f"{ROOT_LOGGER_NAME}.{name}")


def log_event(
    logger: logging.Logger, event: str, *, level: int = logging.INFO, **fields: object
) -> None:
    """Log a named event with structured fields.

    Args:
        logger: the logger to write to.
        event: short snake_case name of what happened, for example ``run_finished``.
        level: logging level, ``logging.INFO`` by default.
        **fields: small facts about the event (numbers, IDs). Never pass secrets
            or raw log content.
    """
    logger.log(level, event, extra={"fields": fields})
