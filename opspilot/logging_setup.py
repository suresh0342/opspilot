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
from pathlib import Path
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
        # Text values are masked before they are turned into JSON. JSON writes
        # some characters differently (a quote becomes \"), and a secret that
        # contains one would otherwise no longer be recognised.
        entry = {
            key: redact(value, self._secrets) if isinstance(value, str) else value
            for key, value in entry.items()
        }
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


def log_failure(
    logger: logging.Logger,
    event: str,
    error: BaseException,
    *,
    level: int = logging.ERROR,
    **fields: object,
) -> None:
    """Log that something failed: the error type and where it was raised.

    The error message is deliberately left out. It can contain data that must
    not be logged (a URL with a token, a piece of a log file). The type and
    the place are enough to find the problem.
    """
    log_event(
        logger,
        event,
        level=level,
        error_type=type(error).__name__,
        raised_at=_raised_at(error),
        **fields,
    )


def _raised_at(error: BaseException) -> str:
    """Return ``file.py:123 in function`` for the innermost place the error came from."""
    frame = error.__traceback__
    if frame is None:
        return "unknown"
    while frame.tb_next is not None:
        frame = frame.tb_next
    code = frame.tb_frame.f_code
    return f"{Path(code.co_filename).name}:{frame.tb_lineno} in {code.co_name}"
