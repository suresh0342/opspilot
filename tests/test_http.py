"""Tests for the shared HTTP helper: timeout, one retry, no redirects, no leaked URL."""

import base64
import json
import logging

import httpx
import pytest

from opspilot.errors import ExternalCallError
from opspilot.integrations import http
from opspilot.integrations.http import (
    DEFAULT_TIMEOUT_SECONDS,
    RETRY_BACKOFF_SECONDS,
    RETRYABLE_STATUS_CODES,
    CheckResult,
    request_with_retry,
)

# Every test in this file runs with HTTP mocked by respx: a request that matches
# no mocked route fails the test instead of reaching the network. Routes that a
# test sets up but never calls are allowed, because some tests check exactly that.
pytestmark = [pytest.mark.respx(assert_all_called=False), pytest.mark.usefixtures("respx_mock")]

# A made-up address. Its path stands in for a secret, like the one in a Slack webhook URL.
URL = "https://service.example.test/hooks/SECRET-PATH"


@pytest.fixture
def pauses() -> list[float]:
    """Collects the pauses the helper asks for (passed as ``sleep``), so no test really waits."""
    return []


def test_a_good_answer_is_returned_after_one_call(respx_mock, pauses):
    route = respx_mock.get(URL).mock(return_value=httpx.Response(200, text="ok"))

    response = request_with_retry("GET", URL, sleep=pauses.append)

    assert (response.status_code, response.text) == (200, "ok")
    assert route.call_count == 1
    assert pauses == []


@pytest.mark.parametrize(
    "error",
    [
        httpx.ReadTimeout("timed out"),
        httpx.ConnectTimeout("timed out"),
        httpx.ConnectError("connection refused"),
        httpx.DecodingError("the answer could not be read"),
    ],
)
def test_one_retry_when_the_first_attempt_ends_without_an_answer(respx_mock, pauses, error):
    route = respx_mock.post(URL).mock(side_effect=[error, httpx.Response(200)])

    response = request_with_retry("POST", URL, json={"text": "hello"}, sleep=pauses.append)

    assert response.status_code == 200
    assert route.call_count == 2
    assert pauses == [RETRY_BACKOFF_SECONDS]


def test_the_retryable_status_codes_are_rate_limiting_and_server_errors():
    assert frozenset({429, 500, 502, 503, 504}) == RETRYABLE_STATUS_CODES


@pytest.mark.parametrize("status", sorted(RETRYABLE_STATUS_CODES))
def test_one_retry_after_a_retryable_status(respx_mock, pauses, status):
    route = respx_mock.get(URL).mock(side_effect=[httpx.Response(status), httpx.Response(200)])

    response = request_with_retry("GET", URL, sleep=pauses.append)

    assert response.status_code == 200
    assert route.call_count == 2
    assert pauses == [RETRY_BACKOFF_SECONDS]


@pytest.mark.parametrize("status", [400, 401, 403, 404])
def test_no_retry_when_the_answer_is_final(respx_mock, pauses, status):
    route = respx_mock.get(URL).mock(return_value=httpx.Response(status))

    response = request_with_retry("GET", URL, sleep=pauses.append)

    assert response.status_code == status  # returned as is: the caller decides what it means
    assert route.call_count == 1
    assert pauses == []


def test_never_more_than_two_attempts_and_the_last_response_is_returned(respx_mock, pauses):
    answers = [httpx.Response(500), httpx.Response(503), httpx.Response(200)]
    route = respx_mock.get(URL).mock(side_effect=answers)

    response = request_with_retry("GET", URL, sleep=pauses.append)

    assert response.status_code == 503  # the third answer is never asked for
    assert route.call_count == 2
    assert pauses == [RETRY_BACKOFF_SECONDS]


def test_two_failures_raise_a_friendly_error_without_the_url(respx_mock, pauses):
    # httpx error messages can contain the URL, like this one does.
    error = httpx.ConnectError(f"all connection attempts failed for {URL}")
    route = respx_mock.get(URL).mock(side_effect=[error, error, httpx.Response(200)])

    with pytest.raises(ExternalCallError) as raised:
        request_with_retry("GET", URL, sleep=pauses.append)

    assert route.call_count == 2
    assert pauses == [RETRY_BACKOFF_SECONDS]
    assert "could not be reached" in raised.value.user_message
    assert "SECRET-PATH" not in raised.value.user_message
    assert "service.example.test" not in raised.value.user_message
    # The httpx error is not attached either, so a printed traceback cannot show the URL.
    assert raised.value.__cause__ is None
    assert raised.value.__context__ is None


def test_a_retryable_status_followed_by_no_answer_raises_the_friendly_error(respx_mock, pauses):
    route = respx_mock.get(URL).mock(side_effect=[httpx.Response(502), httpx.ReadTimeout("slow")])

    with pytest.raises(ExternalCallError):
        request_with_retry("GET", URL, sleep=pauses.append)

    assert route.call_count == 2


def test_no_answer_followed_by_a_retryable_status_returns_that_response(respx_mock, pauses):
    route = respx_mock.get(URL).mock(side_effect=[httpx.ReadTimeout("slow"), httpx.Response(502)])

    response = request_with_retry("GET", URL, sleep=pauses.append)

    assert response.status_code == 502
    assert route.call_count == 2


def test_redirects_are_not_followed(respx_mock, pauses):
    elsewhere = "https://attacker.example.test/collect"
    redirect = httpx.Response(302, headers={"Location": elsewhere})
    route = respx_mock.post(URL).mock(return_value=redirect)
    other_host = respx_mock.route(url=elsewhere).mock(return_value=httpx.Response(200))

    response = request_with_retry("POST", URL, json={"text": "private"}, sleep=pauses.append)

    assert response.status_code == 302
    assert route.call_count == 1
    assert other_host.call_count == 0  # the body and credentials never leave the first host


def test_body_basic_auth_headers_and_timeout_are_sent(respx_mock, pauses):
    route = respx_mock.post(URL).mock(return_value=httpx.Response(201))

    request_with_retry(
        "POST",
        URL,
        json={"text": "hello"},
        auth=("user@example.test", "fake-password"),
        headers={"Accept": "application/json"},
        sleep=pauses.append,
    )

    request = route.calls.last.request
    assert json.loads(request.content) == {"text": "hello"}
    credentials = base64.b64encode(b"user@example.test:fake-password").decode()
    assert request.headers["Authorization"] == f"Basic {credentials}"
    assert request.headers["Accept"] == "application/json"
    # Every phase of the call (connecting, sending, reading) has a time limit.
    assert set(request.extensions["timeout"].values()) == {DEFAULT_TIMEOUT_SECONDS}


def test_a_custom_timeout_is_used(respx_mock, pauses):
    route = respx_mock.get(URL).mock(return_value=httpx.Response(200))

    request_with_retry("GET", URL, timeout=2.5, sleep=pauses.append)

    assert set(route.calls.last.request.extensions["timeout"].values()) == {2.5}


def test_an_address_without_https_is_refused_before_any_call(respx_mock, pauses):
    insecure_url = "http://service.example.test/hooks/SECRET-PATH"
    route = respx_mock.route(url=insecure_url).mock(return_value=httpx.Response(200))

    with pytest.raises(ExternalCallError) as raised:
        request_with_retry("POST", insecure_url, json={"text": "private"}, sleep=pauses.append)

    assert route.call_count == 0
    assert pauses == []
    assert "SECRET-PATH" not in raised.value.user_message


def test_an_invalid_address_gives_the_friendly_error_instead_of_crashing(pauses):
    with pytest.raises(ExternalCallError) as raised:
        request_with_retry(
            "GET", "https://service.example.test:not-a-port/SECRET-PATH", sleep=pauses.append
        )

    assert "SECRET-PATH" not in raised.value.user_message
    assert "not-a-port" not in raised.value.user_message


def test_only_event_names_status_codes_and_error_types_are_logged(respx_mock, pauses, monkeypatch):
    logged = []
    monkeypatch.setattr(
        http, "log_event", lambda logger, event, **fields: logged.append((event, fields))
    )
    error = httpx.ConnectError(f"cannot connect to {URL}")
    respx_mock.post(URL).mock(side_effect=[error, httpx.Response(503)])

    request_with_retry(
        "POST",
        URL,
        json={"text": "private"},
        auth=("user@example.test", "fake-password"),
        sleep=pauses.append,
    )

    # No URL, no body, no credentials and no error message: only these small facts.
    assert logged == [
        (
            "http_call_failed",
            {"level": logging.WARNING, "attempt": 1, "error_type": "ConnectError"},
        ),
        ("http_call_answered", {"attempt": 2, "status_code": 503}),
    ]


def test_the_request_line_that_httpx_logs_itself_is_switched_off(respx_mock, pauses, caplog):
    # httpx writes "HTTP Request: GET <full URL> ..." at INFO level for every request.
    caplog.set_level(logging.INFO)
    respx_mock.get(URL).mock(return_value=httpx.Response(200))

    request_with_retry("GET", URL, sleep=pauses.append)
    logging.getLogger("httpx").warning("warnings of httpx are still logged")

    assert "warnings of httpx are still logged" in caplog.text
    assert "SECRET-PATH" not in caplog.text
    assert "HTTP Request" not in caplog.text


def test_check_result_is_an_ok_flag_with_a_short_detail():
    result = CheckResult(False, "not configured")

    assert (result.ok, result.detail) == (False, "not configured")
