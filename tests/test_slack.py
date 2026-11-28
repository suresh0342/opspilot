"""Tests for the Slack client: role enforcement, dry runs, audit and the connection check."""

import json
from unittest.mock import Mock

import httpx
import pytest

from opspilot.audit import AuditAction
from opspilot.integrations import http, slack
from opspilot.integrations.slack import check_connection, post_to_slack
from opspilot.models import Role
from tests.factories import FAKE_ENV, make_settings

# Every test in this file runs with HTTP mocked by respx: a request that matches
# no mocked route fails the test instead of reaching the network. Routes that a
# test sets up but never calls are allowed, because some tests check exactly that.
pytestmark = [pytest.mark.respx(assert_all_called=False), pytest.mark.usefixtures("respx_mock")]

WEBHOOK_URL = FAKE_ENV["SLACK_WEBHOOK_URL"]
PAYLOAD = {
    "text": "OpsPilot: 1 issue (1 critical) in orders.log",
    "blocks": [{"type": "header", "text": {"type": "plain_text", "text": "Summary"}}],
}


@pytest.fixture(autouse=True)
def no_backoff(monkeypatch):
    """Make the pause before a retry zero seconds long, so the tests do not wait."""
    monkeypatch.setattr(http, "RETRY_BACKOFF_SECONDS", 0.0)


@pytest.fixture
def webhook(respx_mock):
    """The mocked Slack webhook. It accepts every post unless a test changes its answer."""
    return respx_mock.post(WEBHOOK_URL).mock(return_value=httpx.Response(200, text="ok"))


@pytest.fixture
def audit():
    """A stand-in for the audit function that remembers how it was called."""
    return Mock()


# --- post_to_slack: the real post ---------------------------------------------


def test_operator_post_is_sent_as_is_and_audited(webhook, audit):
    result = post_to_slack(PAYLOAD, role=Role.OPERATOR, settings=make_settings(), audit=audit)

    assert result.dry_run is False
    assert result.channel == "#ops-alerts"
    assert result.payload == PAYLOAD
    assert result.note == "Posted to #ops-alerts."
    assert webhook.call_count == 1
    assert json.loads(webhook.calls.last.request.content) == PAYLOAD
    audit.assert_called_once_with("operator", AuditAction.SLACK_POST, "#ops-alerts")


def test_without_a_channel_name_the_audit_target_is_slack(webhook, audit):
    settings = make_settings(SLACK_CHANNEL_NAME=None)

    result = post_to_slack(PAYLOAD, role=Role.OPERATOR, settings=settings, audit=audit)

    assert result.dry_run is False
    assert result.channel is None
    assert result.note == "Posted to Slack."
    audit.assert_called_once_with("operator", AuditAction.SLACK_POST, "slack")


def test_a_timeout_followed_by_success_is_a_real_post(webhook, audit):
    webhook.mock(side_effect=[httpx.ReadTimeout("slow"), httpx.Response(200, text="ok")])

    result = post_to_slack(PAYLOAD, role=Role.OPERATOR, settings=make_settings(), audit=audit)

    assert result.dry_run is False
    assert webhook.call_count == 2
    audit.assert_called_once()


# --- post_to_slack: dry runs --------------------------------------------------


def test_guest_never_posts_even_though_slack_is_configured(webhook, audit):
    settings = make_settings()
    assert settings.slack_configured

    result = post_to_slack(PAYLOAD, role=Role.GUEST, settings=settings, audit=audit)

    # The role is enforced inside post_to_slack: no HTTP call was made at all.
    assert webhook.call_count == 0
    assert result.dry_run is True
    assert result.payload == PAYLOAD
    assert result.channel == "#ops-alerts"
    assert result.note.startswith("Guest session")
    audit.assert_not_called()


@pytest.mark.parametrize("role", ["guest", "admin", "OPERATOR", "", None])
def test_anything_other_than_the_operator_role_is_a_dry_run(webhook, audit, role):
    result = post_to_slack(PAYLOAD, role=role, settings=make_settings(), audit=audit)

    assert result.dry_run is True
    assert webhook.call_count == 0
    audit.assert_not_called()


def test_missing_webhook_url_is_a_dry_run(webhook, audit):
    settings = make_settings(SLACK_WEBHOOK_URL=None)

    result = post_to_slack(PAYLOAD, role=Role.OPERATOR, settings=settings, audit=audit)

    assert result.dry_run is True
    assert result.payload == PAYLOAD
    assert "not configured" in result.note
    assert webhook.call_count == 0
    audit.assert_not_called()


def test_a_removed_webhook_is_a_dry_run_with_the_status_code(webhook, audit):
    webhook.mock(return_value=httpx.Response(404, text="no_service"))

    result = post_to_slack(PAYLOAD, role=Role.OPERATOR, settings=make_settings(), audit=audit)

    assert result.dry_run is True
    assert result.payload == PAYLOAD
    assert "did not accept the message (HTTP 404)" in result.note
    assert "no_service" not in result.note  # users see a friendly note, not the raw answer
    assert webhook.call_count == 1  # 404 is final: no retry
    audit.assert_not_called()


def test_two_server_errors_are_a_dry_run_after_exactly_two_calls(webhook, audit):
    answers = [httpx.Response(500), httpx.Response(500), httpx.Response(200, text="ok")]
    webhook.mock(side_effect=answers)

    result = post_to_slack(PAYLOAD, role=Role.OPERATOR, settings=make_settings(), audit=audit)

    assert result.dry_run is True
    assert "HTTP 500" in result.note
    assert webhook.call_count == 2
    audit.assert_not_called()


def test_two_timeouts_are_a_dry_run(webhook, audit):
    webhook.mock(side_effect=[httpx.ConnectTimeout("slow"), httpx.ReadTimeout("slow")])

    result = post_to_slack(PAYLOAD, role=Role.OPERATOR, settings=make_settings(), audit=audit)

    assert result.dry_run is True
    assert result.note == (
        "Slack could not be reached, so nothing was sent. "
        "This is the message that would have been posted."
    )
    assert webhook.call_count == 2
    audit.assert_not_called()


def test_status_200_without_the_ok_body_does_not_count_as_posted(webhook, audit):
    webhook.mock(return_value=httpx.Response(200, text="<html>Sign in</html>"))

    result = post_to_slack(PAYLOAD, role=Role.OPERATOR, settings=make_settings(), audit=audit)

    assert result.dry_run is True
    audit.assert_not_called()


# --- The webhook URL is a secret ------------------------------------------------


@pytest.mark.parametrize(
    "answer",
    [
        {"return_value": httpx.Response(200, text="ok")},
        {"return_value": httpx.Response(404, text="no_service")},
        {"return_value": httpx.Response(500, text="rollup_error")},
        {"side_effect": httpx.ConnectError(f"cannot connect to {WEBHOOK_URL}")},
    ],
)
def test_the_webhook_url_never_appears_in_a_note(webhook, answer):
    webhook.mock(**answer)

    result = post_to_slack(PAYLOAD, role=Role.OPERATOR, settings=make_settings())

    assert "hooks.slack.com" not in result.note
    assert "TEST" not in result.note  # no part of the URL's secret path either


def test_nothing_secret_is_logged_when_a_post_fails(webhook, monkeypatch):
    logged = []

    def record(logger, event, **fields):
        logged.append((event, fields))

    monkeypatch.setattr(http, "log_event", record)
    monkeypatch.setattr(slack, "log_event", record)
    webhook.mock(side_effect=httpx.ConnectError(f"cannot connect to {WEBHOOK_URL}"))

    post_to_slack(PAYLOAD, role=Role.OPERATOR, settings=make_settings())

    events = [event for event, _ in logged]
    assert events == ["http_call_failed", "http_call_failed", "slack_post_failed"]
    assert "hooks.slack.com" not in repr(logged)  # not the URL ...
    assert PAYLOAD["text"] not in repr(logged)  # ... and not the message


# --- check_connection -----------------------------------------------------------


@pytest.mark.parametrize("body", ["invalid_payload", "no_text"])
def test_check_passes_when_the_webhook_rejects_an_empty_message(webhook, body):
    webhook.mock(return_value=httpx.Response(400, text=body))

    result = check_connection(make_settings())

    assert result.ok is True
    assert "live" in result.detail
    assert webhook.call_count == 1
    # The probe is an empty JSON object, which Slack never posts to the channel.
    assert json.loads(webhook.calls.last.request.content) == {}


@pytest.mark.parametrize(("status", "body"), [(404, "no_service"), (403, "invalid_token")])
def test_check_fails_when_the_webhook_is_gone_or_invalid(webhook, status, body):
    webhook.mock(return_value=httpx.Response(status, text=body))

    result = check_connection(make_settings())

    assert result.ok is False
    assert f"HTTP {status}" in result.detail
    assert "hooks.slack.com" not in result.detail


def test_check_fails_when_slack_cannot_be_reached(webhook):
    webhook.mock(side_effect=httpx.ConnectError(f"cannot connect to {WEBHOOK_URL}"))

    result = check_connection(make_settings())

    assert result.ok is False
    assert "could not be reached" in result.detail
    assert "hooks.slack.com" not in result.detail
    assert webhook.call_count == 2


def test_check_reports_not_configured_without_any_call(webhook):
    result = check_connection(make_settings(SLACK_WEBHOOK_URL=None))

    assert result == (False, "not configured")
    assert webhook.call_count == 0
