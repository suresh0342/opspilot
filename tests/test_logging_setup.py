"""Tests for structured logging and secret redaction."""

import json
import logging

from opspilot.logging_setup import (
    REDACTED,
    JsonFormatter,
    configure_logging,
    get_logger,
    log_event,
    redact,
)


def _format(message: str, secrets=(), **fields) -> dict:
    record = logging.LogRecord("opspilot.test", logging.INFO, __file__, 1, message, None, None)
    record.fields = fields
    return json.loads(JsonFormatter(secrets).format(record))


def test_known_secret_values_are_masked():
    assert redact("token=abc123xyz end", ["abc123xyz"]) == f"token={REDACTED} end"


def test_secret_looking_patterns_are_masked_without_knowing_the_value():
    samples = [
        "sk-or-v1-" + "a" * 40,
        "https://hooks.slack.com/services/T000/B000/XXXXXXXX",
        "ATATT3x" + "A" * 30,
        "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA",
        "Authorization: Bearer abcdefghijklmnop",
        "Authorization: Basic dXNlcjpwYXNzd29yZA==",
    ]
    for sample in samples:
        cleaned = redact(f"before {sample} after")
        assert REDACTED in cleaned, sample
        assert sample.split()[-1] not in cleaned, sample


def test_credentials_inside_urls_are_masked():
    cleaned = redact("could not connect to postgresql://app_user:s3cr3t-pw@db.example/prod")
    assert "s3cr3t-pw" not in cleaned
    assert "app_user" not in cleaned
    assert "db.example/prod" in cleaned  # the non-secret part stays readable


def test_ordinary_text_is_left_alone():
    text = "run_finished issues=4 duration_ms=5120 url=https://example.test/page"
    assert redact(text) == text


def test_formatter_writes_one_json_object_with_fields():
    entry = _format("run_finished", issues=4, run_id="run-1")
    assert entry["event"] == "run_finished"
    assert entry["level"] == "INFO"
    assert entry["logger"] == "opspilot.test"
    assert entry["issues"] == 4
    assert entry["run_id"] == "run-1"
    assert entry["time"].endswith("+00:00")


def test_formatter_masks_secrets_in_message_and_fields():
    entry = _format("failed for key my-secret-value", ["my-secret-value"], detail="my-secret-value")
    assert "my-secret-value" not in json.dumps(entry)


def test_exceptions_are_logged_by_type_only():
    try:
        raise ValueError("contains raw log content that must not be logged")
    except ValueError:
        record = logging.LogRecord(
            "opspilot.test", logging.ERROR, __file__, 1, "step_failed", None, logging.sys.exc_info()
        )
    entry = json.loads(JsonFormatter().format(record))
    assert entry["error_type"] == "ValueError"
    assert "raw log content" not in json.dumps(entry)


def test_configure_logging_is_idempotent_and_redacts(capsys):
    configure_logging(["top-secret-token"])
    configure_logging(["top-secret-token"])  # a second call must not add a second handler
    logger = get_logger("opspilot.demo")
    assert len(logging.getLogger("opspilot").handlers) == 1
    log_event(logger, "probe", note="value top-secret-token here")
    captured = capsys.readouterr().err.strip().splitlines()
    assert len(captured) == 1
    assert "top-secret-token" not in captured[0]
    assert json.loads(captured[0])["event"] == "probe"


def test_get_logger_places_loggers_under_the_app_root():
    assert get_logger("opspilot.llm").name == "opspilot.llm"
    assert get_logger("check_setup").name == "opspilot.check_setup"
