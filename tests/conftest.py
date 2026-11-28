"""Shared pytest setup.

Three things apply to every test automatically:

* tests can never open a real network connection, and
* tests can never read the real ``.env`` file or real credentials from the
  environment, and
* the pause before an HTTP retry is skipped, so the suite stays fast.

So a test that forgets to mock something fails loudly instead of calling a real
service with real secrets.
"""

import socket

import pytest

import code_freshness
from opspilot import config
from opspilot.integrations import http

# app.py loads the package again when the files on disk do not match what is in
# memory. In a test run the package in memory is the right one: that is noted here.
code_freshness.trust_loaded_modules("opspilot", config.PROJECT_ROOT / "opspilot")


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Fail any test that tries to open a network connection."""

    def refuse(self, address, *args, **kwargs):
        raise AssertionError(f"Tests must not use the network (tried to reach {address!r}).")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)


@pytest.fixture(autouse=True)
def no_real_settings(monkeypatch):
    """Hide the developer's real configuration from the code under test."""
    monkeypatch.setattr(config, "load_dotenv", lambda *args, **kwargs: False)
    for key in config.ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


@pytest.fixture(autouse=True)
def no_retry_pause(request, monkeypatch):
    """Skip the pause before an HTTP retry (the retry itself still happens).

    The tests of the HTTP helper itself are left alone: they pass their own
    fake ``sleep`` and check the real length of the pause.
    """
    if request.module.__name__ != "tests.test_http":
        monkeypatch.setattr(http, "RETRY_BACKOFF_SECONDS", 0.0)
