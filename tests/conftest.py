"""Shared pytest setup.

Two safety nets apply to every test automatically:

* tests can never open a real network connection, and
* tests can never read the real ``.env`` file or real credentials from the
  environment.

So a test that forgets to mock something fails loudly instead of calling a real
service with real secrets.
"""

import socket

import pytest

from opspilot import config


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
