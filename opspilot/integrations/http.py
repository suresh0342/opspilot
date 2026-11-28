"""The one place in OpsPilot that makes HTTP calls to external services.

Slack and JIRA are both called through ``request_with_retry``, so every
external call follows the same safety rules:

* Only ``https://`` addresses are called, so secrets never travel unencrypted.
* Every call has a timeout, so a slow service can never hang the app.
* One retry after a short pause, for problems that are usually temporary
  (timeouts, connection errors, "try again later" status codes).
* Redirects are not followed: a secret (the Slack webhook URL, the JIRA
  credentials) is only ever sent to the address that was configured.
* Only event names, status codes and exception types are logged. URLs, headers
  and bodies are not: the Slack webhook URL is itself a secret, and the error
  messages of httpx can contain the URL. The request line that httpx would log
  by itself is switched off for the same reason.
"""

import logging
import time
from collections.abc import Callable
from typing import Any, NamedTuple

import httpx

from opspilot.errors import ExternalCallError
from opspilot.logging_setup import get_logger, log_event

logger = get_logger(__name__)

# httpx writes a log line of its own for every request, at INFO level, and that
# line contains the full URL. The Slack webhook URL is a secret, so those lines
# are switched off here. Warnings and errors from httpx are still logged.
logging.getLogger("httpx").setLevel(logging.WARNING)

DEFAULT_TIMEOUT_SECONDS = 10.0
RETRY_BACKOFF_SECONDS = 1.0
# Status codes that mean "temporary problem, try again": rate limiting and server errors.
RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})

# Everything httpx raises when a call ends without a usable answer: timeouts,
# connection problems and unreadable responses (HTTPError), and an address that
# is not a valid URL (InvalidURL).
_NO_ANSWER_ERRORS = (httpx.HTTPError, httpx.InvalidURL)


class CheckResult(NamedTuple):
    """The outcome of a connection check, as printed by ``check_setup.py``."""

    ok: bool
    detail: str  # short, friendly, no secrets


def request_with_retry(
    method: str,
    url: str,
    *,
    json: dict[str, Any] | None = None,
    auth: tuple[str, str] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    sleep: Callable[[float], None] = time.sleep,
) -> httpx.Response:
    """Make an HTTP call, with one retry if the first attempt hit a temporary problem.

    The call is retried once, after ``RETRY_BACKOFF_SECONDS``, when the first
    attempt got no answer (timeout, connection error) or a status code in
    ``RETRYABLE_STATUS_CODES``. There are never more than two attempts.

    Args:
        method: the HTTP method, for example ``"POST"``.
        url: the full ``https://`` address. It can be a secret, so it is never logged.
        json: the request body, sent as JSON.
        auth: a ``(user name, password)`` pair for HTTP basic auth.
        headers: extra request headers.
        timeout: seconds to wait in each phase of one attempt (connecting,
            sending, waiting for the answer).
        sleep: the function that pauses before the retry. Tests pass a fake
            one so that they do not really wait.

    Returns:
        The response of the last attempt, whatever its status code. The caller
        decides what a status code means.

    Raises:
        ExternalCallError: the address is not ``https://``, or the last attempt
            ended without an answer. The message is friendly and never
            contains the URL.
    """
    if not url.startswith("https://"):
        raise ExternalCallError("Only secure (https) addresses can be called.")

    def send_once(attempt: int) -> httpx.Response | None:
        """Make one attempt. Return ``None`` when it ended without an answer."""
        try:
            response = httpx.request(
                method,
                url,
                json=json,
                auth=auth,
                headers=headers,
                timeout=timeout,
                follow_redirects=False,
            )
        except _NO_ANSWER_ERRORS as error:
            # Only the type of the error is logged: its message can contain the URL.
            log_event(
                logger,
                "http_call_failed",
                level=logging.WARNING,
                attempt=attempt,
                error_type=type(error).__name__,
            )
            return None
        log_event(logger, "http_call_answered", attempt=attempt, status_code=response.status_code)
        return response

    response = send_once(attempt=1)
    if response is not None and response.status_code not in RETRYABLE_STATUS_CODES:
        return response

    sleep(RETRY_BACKOFF_SECONDS)
    response = send_once(attempt=2)
    if response is None:
        # Raised here, outside the ``except`` block above, so the httpx error
        # (and the URL inside it) is not attached to this friendly error.
        raise ExternalCallError("The service could not be reached. Please try again in a moment.")
    return response
