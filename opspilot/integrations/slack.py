"""Slack client: posts a message through an incoming webhook.

The rule "guests never post to Slack" is enforced here, inside the function
that makes the call, so no caller (the UI, the command line, a future script)
can bypass it by mistake.

Whenever a real post is not allowed, not possible or does not work, the result
is a "dry run": the caller gets back the exact message that would have been
posted, with a friendly note that says why nothing was sent. ``post_to_slack``
never raises.

The webhook URL is a secret (anyone who knows it can post to the channel), so
it is never logged and never put into a note.
"""

import logging
from typing import Any

from opspilot.audit import AuditAction, AuditFn, no_audit
from opspilot.config import Settings
from opspilot.errors import ExternalCallError
from opspilot.integrations.http import CheckResult, request_with_retry
from opspilot.logging_setup import get_logger, log_event
from opspilot.models import Role, SlackResult

logger = get_logger(__name__)

# How a live webhook answers an empty JSON object. Both answers mean "this is
# not a message", so nothing is posted to the channel.
_EMPTY_MESSAGE_ANSWERS = frozenset({"invalid_payload", "no_text"})


def _dry_run(payload: dict[str, Any], channel: str | None, reason: str) -> SlackResult:
    """Build the result for "nothing was posted". The note starts with the reason."""
    return SlackResult(
        dry_run=True,
        channel=channel,
        payload=payload,
        note=f"{reason} This is the message that would have been posted.",
    )


def post_to_slack(
    payload: dict[str, Any], *, role: Role, settings: Settings, audit: AuditFn = no_audit
) -> SlackResult:
    """Post ``payload`` to Slack, or return it as a dry run. Never raises.

    Args:
        payload: the JSON body for the webhook (``text`` and ``blocks``). It is
            sent exactly as given.
        role: who is using the app. Only an operator can make a real post.
        settings: the app settings (webhook URL and channel name).
        audit: called once after a real post, to record it in the audit log.

    Returns:
        The outcome. ``dry_run`` is True when nothing was posted, and ``note``
        then says why.
    """
    # The role is checked first: a guest must never cause a real post, whatever else is true.
    if role != Role.OPERATOR:
        # A guest is not told which channel the operator has configured.
        return _dry_run(payload, None, "Guest session: guests never post to Slack.")
    channel = settings.slack_channel_name
    if settings.slack_webhook_url is None:
        return _dry_run(payload, channel, "Slack is not configured, so nothing was sent.")

    try:
        response = request_with_retry(
            "POST", settings.slack_webhook_url.get_secret_value(), json=payload
        )
    except ExternalCallError:
        log_event(logger, "slack_post_failed", level=logging.WARNING)
        return _dry_run(payload, channel, "Slack could not be reached, so nothing was sent.")
    # Slack confirms a post with status 200 and the plain text "ok".
    if response.status_code != 200 or response.text.strip() != "ok":
        log_event(
            logger, "slack_post_rejected", level=logging.WARNING, status_code=response.status_code
        )
        reason = f"Slack did not accept the message (HTTP {response.status_code})."
        return _dry_run(payload, channel, reason)

    audit(Role.OPERATOR.value, AuditAction.SLACK_POST, channel or "slack")
    log_event(logger, "slack_post_ok")
    return SlackResult(
        dry_run=False, channel=channel, payload=payload, note=f"Posted to {channel or 'Slack'}."
    )


def check_connection(settings: Settings) -> CheckResult:
    """Check that the webhook works, without posting anything to the channel.

    The check sends an empty JSON object, which is not a valid message. A live
    webhook rejects it with HTTP 400; a webhook that was removed or never
    existed answers 403 or 404.
    """
    if settings.slack_webhook_url is None:
        return CheckResult(False, "not configured")
    try:
        response = request_with_retry(
            "POST", settings.slack_webhook_url.get_secret_value(), json={}
        )
    except ExternalCallError as error:
        return CheckResult(False, error.user_message)
    if response.status_code == 400 and response.text.strip() in _EMPTY_MESSAGE_ANSWERS:
        return CheckResult(True, "webhook is live (nothing was posted)")
    return CheckResult(
        False, f"webhook check failed (HTTP {response.status_code}): check SLACK_WEBHOOK_URL"
    )
