"""Tests for the make_password_hash.py command-line script."""

import getpass
import io
import re
import tomllib
import warnings

import argon2
from dotenv import dotenv_values

import make_password_hash
from make_password_hash import MIN_PASSWORD_LENGTH
from opspilot.auth import MAX_CREDENTIAL_LENGTH, verify_operator_credentials
from opspilot.config import build_settings

PASSWORD = "test-only-new-operator-password"


def run_script(*typed: str) -> tuple[int, str, list[str]]:
    """Run the script with scripted typing.

    Returns the exit code, everything the script printed and the prompts it showed.
    """
    answers = iter(typed)
    prompts: list[str] = []
    printed: list[str] = []

    def fake_getpass(prompt: str) -> str:
        prompts.append(prompt)
        return next(answers)

    exit_code = make_password_hash.main(getpass_fn=fake_getpass, output=printed.append)
    return exit_code, "\n".join(printed), prompts


def printed_lines(printed: str) -> tuple[str, str]:
    """Return the .env line and the Streamlit secrets line from the script's output."""
    env_line = re.search(r"^OPERATOR_PASSWORD_HASH='.+'$", printed, re.MULTILINE)
    toml_line = re.search(r"^OPERATOR_PASSWORD_HASH = '.+'$", printed, re.MULTILINE)
    assert env_line is not None, "the .env line is missing"
    assert toml_line is not None, "the Streamlit secrets line is missing"
    return env_line.group(), toml_line.group()


def test_password_is_asked_for_twice_and_never_printed():
    exit_code, printed, prompts = run_script(PASSWORD, PASSWORD)
    assert exit_code == 0
    assert len(prompts) == 2  # both times through getpass, so the typing stays hidden
    assert PASSWORD not in printed
    assert all(PASSWORD not in prompt for prompt in prompts)


def test_printed_lines_hold_an_argon2id_hash_that_fits_the_password():
    _, printed, _ = run_script(PASSWORD, PASSWORD)
    env_line, toml_line = printed_lines(printed)
    # Read both lines the way the real tools do: python-dotenv for .env, TOML for Streamlit.
    from_env = dotenv_values(stream=io.StringIO(env_line))["OPERATOR_PASSWORD_HASH"]
    from_toml = tomllib.loads(toml_line)["OPERATOR_PASSWORD_HASH"]
    assert from_env == from_toml
    assert from_env.startswith("$argon2id$")
    assert argon2.PasswordHasher().verify(from_env, PASSWORD)


def test_printed_env_line_lets_the_operator_sign_in():
    _, printed, _ = run_script(PASSWORD, PASSWORD)
    env_line, _ = printed_lines(printed)
    # Some tools hand the value over with its quotes; config.py removes them.
    quoted_value = env_line.removeprefix("OPERATOR_PASSWORD_HASH=")
    settings = build_settings(
        {"OPERATOR_USERNAME": "operator", "OPERATOR_PASSWORD_HASH": quoted_value}
    )
    assert settings.problems == ()
    assert verify_operator_credentials("operator", PASSWORD, settings)
    assert not verify_operator_credentials("operator", "another-password", settings)


def test_every_run_prints_a_different_hash():
    first, _ = printed_lines(run_script(PASSWORD, PASSWORD)[1])
    second, _ = printed_lines(run_script(PASSWORD, PASSWORD)[1])
    assert first != second  # a new random salt every time


def test_passwords_that_do_not_match_are_refused():
    exit_code, printed, _ = run_script(PASSWORD, PASSWORD + "-typo")
    assert exit_code == 1
    assert "not the same" in printed
    assert "$argon2" not in printed  # no hash was printed
    assert PASSWORD not in printed


def test_short_password_is_refused():
    too_short = "x" * (MIN_PASSWORD_LENGTH - 1)
    exit_code, printed, _ = run_script(too_short, too_short)
    assert exit_code == 1
    assert "at least 12 characters" in printed
    assert "$argon2" not in printed
    assert too_short not in printed


def test_password_of_exactly_the_minimum_length_is_accepted():
    shortest = "x" * MIN_PASSWORD_LENGTH
    exit_code, printed, _ = run_script(shortest, shortest)
    assert exit_code == 0
    assert "$argon2id$" in printed


def test_password_too_long_for_the_sign_in_form_is_refused():
    too_long = "x" * (MAX_CREDENTIAL_LENGTH + 1)
    exit_code, printed, _ = run_script(too_long, too_long)
    assert exit_code == 1
    assert f"at most {MAX_CREDENTIAL_LENGTH} characters" in printed
    assert "$argon2" not in printed


def test_script_stops_when_the_terminal_cannot_hide_the_typing():
    def getpass_that_would_echo(prompt: str) -> str:
        # This is what the real getpass does when it cannot switch the echo off.
        warnings.warn("Can not control echo on the terminal.", getpass.GetPassWarning, stacklevel=2)
        return PASSWORD

    printed: list[str] = []
    exit_code = make_password_hash.main(getpass_fn=getpass_that_would_echo, output=printed.append)
    assert exit_code == 1
    assert "cannot hide what you type" in "\n".join(printed)
    assert "$argon2" not in "\n".join(printed)
