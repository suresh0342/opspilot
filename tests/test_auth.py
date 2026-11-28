"""Tests for sign-in, lockout, session timeout and the guest quota.

No password hash is stored in this file: every hash is made while the tests
run. Time never passes for real either: the tests hand in ``now``.
"""

import dataclasses
import hmac
import logging
import types
from collections.abc import Iterator

import argon2
import pytest
from pydantic import SecretStr

from opspilot import auth
from opspilot.audit import ANONYMOUS_ACTOR, AUDIT_ACTORS, AuditAction
from opspilot.auth import (
    GUEST_MAX_LIVE_RUNS,
    LOCKOUT_SECONDS,
    MAX_CREDENTIAL_LENGTH,
    MAX_FAILED_ATTEMPTS,
    SESSION_TIMEOUT_SECONDS,
    AuthSession,
    can_start_live_run,
    continue_as_guest,
    hash_password,
    is_session_expired,
    live_runs_left,
    record_live_run,
    seconds_until_unlock,
    sign_in_operator,
    sign_out,
    touch,
    verify_operator_credentials,
)
from opspilot.config import Settings
from opspilot.models import Role
from tests.factories import FAKE_ENV, make_settings

USERNAME = FAKE_ENV["OPERATOR_USERNAME"]
PASSWORD = "test-only-operator-password"
WRONG_PASSWORD = "test-only-wrong-password"
START = 1_000_000.0  # the "current time" of tests that control the clock

# argon2 is slow on purpose. The tests make their hashes with the cheapest
# possible settings; checking a hash works whatever settings it was made with.
CHEAP_HASHER = argon2.PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)


@pytest.fixture(scope="module")
def settings() -> Settings:
    """Settings with an operator account whose password is ``PASSWORD``."""
    return make_settings(OPERATOR_PASSWORD_HASH=CHEAP_HASHER.hash(PASSWORD))


@pytest.fixture
def verify_calls(monkeypatch) -> list[str]:
    """Let argon2 run for real, but remember the hash of every verification."""
    hashes: list[str] = []
    real_verify = argon2.PasswordHasher.verify

    def recording_verify(hasher, password_hash, password):
        hashes.append(password_hash)
        return real_verify(hasher, password_hash, password)

    monkeypatch.setattr(argon2.PasswordHasher, "verify", recording_verify)
    return hashes


@pytest.fixture
def logged(monkeypatch) -> list[tuple[str, dict]]:
    """Collect what ``auth`` logs as (event name, fields) instead of writing it."""
    events: list[tuple[str, dict]] = []

    def fake_log_event(logger, event, *, level=logging.INFO, **fields):
        events.append((event, fields))

    monkeypatch.setattr(auth, "log_event", fake_log_event)
    return events


@pytest.fixture
def dummy_hashes_made(monkeypatch) -> Iterator[list[str]]:
    """Start without a dummy hash and remember every dummy hash that gets made.

    The dummy hashes are made with the cheap settings, to keep the tests fast.
    """
    made: list[str] = []

    def cheap_hash_password(password):
        made.append(CHEAP_HASHER.hash(password))
        return made[-1]

    monkeypatch.setattr(auth, "hash_password", cheap_hash_password)
    auth._dummy_hash.cache_clear()
    yield made
    auth._dummy_hash.cache_clear()  # later tests make their own, real dummy hash


class AuditRecorder:
    """Stands in for the audit log: remembers every entry."""

    def __init__(self):
        self.entries = []

    def __call__(self, actor_role, action, target):
        self.entries.append((actor_role, action, target))


def fail_sign_in(session, settings, times, *, now=START):
    """Try to sign in ``times`` times with a wrong password; return the last result."""
    for _ in range(times):
        result = sign_in_operator(session, USERNAME, WRONG_PASSWORD, settings, now=now)
    return result


def test_limits_match_the_product_rules():
    assert MAX_FAILED_ATTEMPTS == 5
    assert LOCKOUT_SECONDS == 5 * 60
    assert SESSION_TIMEOUT_SECONDS == 30 * 60
    assert GUEST_MAX_LIVE_RUNS == 3
    assert MAX_CREDENTIAL_LENGTH == 256


# --------------------------------------------------------------------------
# hash_password
# --------------------------------------------------------------------------


def test_hash_password_makes_salted_argon2id_hashes_with_the_library_defaults():
    first = hash_password(PASSWORD)
    second = hash_password(PASSWORD)
    hasher = argon2.PasswordHasher()
    assert first.startswith("$argon2id$")
    assert first != second  # a new random salt every time
    assert hasher.verify(first, PASSWORD)
    assert hasher.verify(second, PASSWORD)
    assert not hasher.check_needs_rehash(first)  # made with the library's default cost


# --------------------------------------------------------------------------
# verify_operator_credentials
# --------------------------------------------------------------------------


def test_correct_credentials_are_accepted(settings):
    assert verify_operator_credentials(USERNAME, PASSWORD, settings) is True


@pytest.mark.parametrize(
    ("username", "password"),
    [
        (USERNAME, WRONG_PASSWORD),
        ("someone-else", PASSWORD),
        ("someone-else", WRONG_PASSWORD),
        (USERNAME.upper(), PASSWORD),  # the username has to match exactly
        (f"{USERNAME} ", PASSWORD),
        (USERNAME, f"{PASSWORD} "),
        (USERNAME, ""),
        ("", ""),
    ],
)
def test_wrong_credentials_are_rejected(settings, username, password):
    assert verify_operator_credentials(username, password, settings) is False


def test_hash_from_hash_password_works_with_non_ascii_credentials():
    username = "opérateur"
    password = "pässwörd-\N{LOCK}-test-only"
    settings = make_settings(
        OPERATOR_USERNAME=username, OPERATOR_PASSWORD_HASH=hash_password(password)
    )
    assert verify_operator_credentials(username, password, settings)
    assert not verify_operator_credentials("operateur", password, settings)
    assert not verify_operator_credentials(username, "passwörd-\N{LOCK}-test-only", settings)


def test_without_an_operator_account_nobody_is_accepted():
    password_hash = CHEAP_HASHER.hash(PASSWORD)
    no_hash = make_settings()  # the factory sets a username but no password hash
    no_username = make_settings(OPERATOR_USERNAME=None, OPERATOR_PASSWORD_HASH=password_hash)
    neither = make_settings(OPERATOR_USERNAME=None)
    assert not verify_operator_credentials(USERNAME, PASSWORD, no_hash)
    assert not verify_operator_credentials(USERNAME, PASSWORD, no_username)
    # An empty username equals the stand-in username and the password fits the
    # stored hash, but half an account is no account.
    assert not verify_operator_credentials("", PASSWORD, no_username)
    assert not verify_operator_credentials("", "", neither)


def test_usernames_are_compared_with_compare_digest_on_utf8_bytes(settings, monkeypatch):
    compared = []

    def recording_compare_digest(first, second):
        compared.append((first, second))
        return hmac.compare_digest(first, second)

    # Replace the "hmac" module that auth uses, to see what gets compared.
    fake_hmac = types.SimpleNamespace(compare_digest=recording_compare_digest)
    monkeypatch.setattr(auth, "hmac", fake_hmac)
    no_account = make_settings(OPERATOR_USERNAME=None)
    assert not verify_operator_credentials("opérateur", PASSWORD, settings)
    assert not verify_operator_credentials("opérateur", PASSWORD, no_account)
    typed = "opérateur".encode()
    # The comparison also runs when there is no account to compare with.
    assert compared == [(typed, USERNAME.encode()), (typed, b"")]


def test_wrong_username_still_costs_one_argon2_verification(settings, verify_calls):
    stored_hash = settings.operator_password_hash.get_secret_value()
    dummy_hash = auth._dummy_hash()

    # Wrong username with the right password: argon2 runs once, against the
    # dummy hash. The operator's hash is not touched.
    assert not verify_operator_credentials("someone-else", PASSWORD, settings)
    assert verify_calls == [dummy_hash]

    # Right username: argon2 runs once, against the operator's hash.
    assert not verify_operator_credentials(USERNAME, WRONG_PASSWORD, settings)
    assert verify_operator_credentials(USERNAME, PASSWORD, settings)
    assert verify_calls == [dummy_hash, stored_hash, stored_hash]


def test_without_an_operator_account_one_verification_against_the_dummy_hash_still_runs(
    verify_calls, dummy_hashes_made
):
    for _ in range(3):
        assert not verify_operator_credentials(USERNAME, PASSWORD, make_settings())
    assert len(dummy_hashes_made) == 1  # made on the first call, then reused
    assert verify_calls == dummy_hashes_made * 3  # every call ran one verification against it


def test_first_check_makes_the_dummy_hash_even_when_the_username_is_right(
    settings, dummy_hashes_made
):
    # Otherwise the first wrong username after a restart would take longer than
    # the first right one, and that difference would give the username away.
    assert verify_operator_credentials(USERNAME, PASSWORD, settings)
    assert len(dummy_hashes_made) == 1


def test_dummy_hash_costs_as_much_as_a_real_operator_hash():
    auth._dummy_hash.cache_clear()
    dummy = auth._dummy_hash()
    assert dummy.startswith("$argon2id$")
    assert not argon2.PasswordHasher().check_needs_rehash(dummy)  # the library's default cost
    assert auth._dummy_hash() is dummy  # made once, then reused


def test_damaged_stored_hash_counts_as_wrong_password(settings, logged):
    good_hash = settings.operator_password_hash.get_secret_value()
    damaged_hashes = [
        "$argon2id$not-a-real-hash",
        good_hash[:-10],  # cut off
        good_hash.replace("$m=", "$m=x"),  # nonsense cost
        good_hash + "é",  # not ASCII
    ]
    for damaged in damaged_hashes:
        # config.py refuses a damaged hash at startup. The settings are built
        # directly here to test the last line of defence inside auth.py.
        broken = Settings(operator_username=USERNAME, operator_password_hash=SecretStr(damaged))
        assert verify_operator_credentials(USERNAME, PASSWORD, broken) is False
    # The owner finds a hint in the log; a normal wrong password leaves none.
    assert logged == [("operator_password_hash_unusable", {})] * len(damaged_hashes)
    assert not verify_operator_credentials(USERNAME, WRONG_PASSWORD, settings)
    assert len(logged) == len(damaged_hashes)


def test_stored_value_that_is_no_hash_is_never_compared_as_plain_text():
    # config.py refuses such a value. The settings are built directly here to
    # test the last line of defence.
    plain_text = Settings(operator_username=USERNAME, operator_password_hash=SecretStr(PASSWORD))
    assert verify_operator_credentials(USERNAME, PASSWORD, plain_text) is False


def test_over_long_input_is_rejected_without_hashing(settings, verify_calls, dummy_hashes_made):
    too_long = "x" * (MAX_CREDENTIAL_LENGTH + 1)
    assert not verify_operator_credentials(USERNAME, too_long, settings)
    assert not verify_operator_credentials(too_long, PASSWORD, settings)
    assert verify_calls == []  # argon2 checked nothing ...
    assert dummy_hashes_made == []  # ... and hashed nothing


def test_longest_allowed_password_is_still_checked(verify_calls):
    longest = "x" * MAX_CREDENTIAL_LENGTH
    settings = make_settings(OPERATOR_PASSWORD_HASH=CHEAP_HASHER.hash(longest))
    assert verify_operator_credentials(USERNAME, longest, settings)
    assert len(verify_calls) == 1


@pytest.mark.parametrize(
    "odd",
    ["\ud800", "\x00", "line\nbreak", "\N{LOCK}" * 50],
    ids=["half a character (lone surrogate)", "NUL character", "line break", "emoji"],
)
def test_odd_characters_cannot_crash_the_check(settings, odd):
    assert verify_operator_credentials(odd, odd, settings) is False
    assert verify_operator_credentials(USERNAME, odd, settings) is False


# --------------------------------------------------------------------------
# sign_in_operator
# --------------------------------------------------------------------------


def test_successful_sign_in_starts_an_operator_session(settings):
    session = AuthSession(failed_attempts=3, live_runs_used=2)
    audit = AuditRecorder()
    result = sign_in_operator(session, USERNAME, PASSWORD, settings, audit, now=START)
    assert result.success
    assert result.message
    assert session.role is Role.OPERATOR
    assert session.failed_attempts == 0
    assert session.locked_until == 0.0
    assert session.last_activity == START
    assert session.live_runs_used == 2  # the run counter belongs to the browser session
    assert audit.entries == [("operator", AuditAction.SIGN_IN_SUCCESS, "operator")]


def test_wrong_username_and_wrong_password_look_exactly_the_same(settings):
    wrong_password = sign_in_operator(AuthSession(), USERNAME, WRONG_PASSWORD, settings, now=START)
    wrong_username = sign_in_operator(AuthSession(), "someone-else", PASSWORD, settings, now=START)
    assert wrong_password == wrong_username
    assert not wrong_password.success
    assert wrong_password.message == "Wrong username or password. 4 attempts left."


def test_failure_message_counts_the_attempts_down(settings):
    session = AuthSession()
    messages = [
        sign_in_operator(session, USERNAME, WRONG_PASSWORD, settings, now=START).message
        for _ in range(MAX_FAILED_ATTEMPTS - 1)
    ]
    assert messages == [
        "Wrong username or password. 4 attempts left.",
        "Wrong username or password. 3 attempts left.",
        "Wrong username or password. 2 attempts left.",
        "Wrong username or password. 1 attempt left.",
    ]
    assert session.failed_attempts == MAX_FAILED_ATTEMPTS - 1
    assert seconds_until_unlock(session, now=START) == 0  # four failures do not lock


def test_fifth_failure_locks_the_session(settings):
    session = AuthSession()
    result = fail_sign_in(session, settings, times=MAX_FAILED_ATTEMPTS)
    assert not result.success
    assert result.message.startswith("Wrong username or password.")
    assert "locked for 5 minutes" in result.message
    assert session.role is None
    assert session.locked_until == START + LOCKOUT_SECONDS
    assert session.failed_attempts == 0  # five new attempts once the lock is over
    assert seconds_until_unlock(session, now=START) == LOCKOUT_SECONDS


def test_locked_session_refuses_the_correct_password_without_checking_it(settings, verify_calls):
    session = AuthSession()
    fail_sign_in(session, settings, times=MAX_FAILED_ATTEMPTS)
    checks_so_far = len(verify_calls)
    audit = AuditRecorder()
    result = sign_in_operator(session, USERNAME, PASSWORD, settings, audit, now=START + 60)
    assert not result.success
    assert "try again in 4 minutes" in result.message
    assert session.role is None
    assert len(verify_calls) == checks_so_far  # the password was not looked at
    assert session.locked_until == START + LOCKOUT_SECONDS  # the lock did not get longer
    assert audit.entries == []


def test_lock_ends_when_the_lockout_time_has_passed(settings):
    session = AuthSession()
    fail_sign_in(session, settings, times=MAX_FAILED_ATTEMPTS)
    unlock_time = START + LOCKOUT_SECONDS

    just_before = sign_in_operator(session, USERNAME, PASSWORD, settings, now=unlock_time - 0.5)
    assert not just_before.success
    assert "try again in 1 second." in just_before.message  # part of a second is rounded up
    assert seconds_until_unlock(session, now=unlock_time - 0.5) == 1

    assert seconds_until_unlock(session, now=unlock_time) == 0
    assert sign_in_operator(session, USERNAME, PASSWORD, settings, now=unlock_time).success
    assert session.role is Role.OPERATOR
    assert session.locked_until == 0.0


def test_after_a_lock_there_are_five_new_attempts(settings):
    session = AuthSession()
    fail_sign_in(session, settings, times=MAX_FAILED_ATTEMPTS)
    later = START + LOCKOUT_SECONDS

    fourth = fail_sign_in(session, settings, times=MAX_FAILED_ATTEMPTS - 1, now=later)
    assert fourth.message.endswith("1 attempt left.")
    assert seconds_until_unlock(session, now=later) == 0

    fail_sign_in(session, settings, times=1, now=later)
    assert seconds_until_unlock(session, now=later) == LOCKOUT_SECONDS


def test_session_that_was_never_locked_needs_no_waiting():
    assert seconds_until_unlock(AuthSession(), now=START) == 0


def test_sign_in_without_an_operator_account_gives_a_friendly_message(verify_calls):
    session = AuthSession()
    audit = AuditRecorder()
    for _ in range(MAX_FAILED_ATTEMPTS + 1):
        result = sign_in_operator(session, USERNAME, PASSWORD, make_settings(), audit, now=START)
    assert not result.success
    assert "not set up" in result.message
    assert session == AuthSession()  # nothing was counted and nothing got locked
    assert verify_calls == []
    assert audit.entries == []


def test_audit_entries_are_exact_and_never_contain_what_was_typed():
    # The operator's username is not the word "operator" here. That shows the
    # audit target is a fixed word: not even the right username is recorded.
    settings = make_settings(
        OPERATOR_USERNAME="site-admin", OPERATOR_PASSWORD_HASH=CHEAP_HASHER.hash(PASSWORD)
    )
    session = AuthSession()
    audit = AuditRecorder()
    sign_in_operator(session, "typed-user-name", "typed-pass-word", settings, audit, now=START)
    sign_in_operator(session, "site-admin", "typed-pass-word", settings, audit, now=START)
    sign_in_operator(session, "site-admin", PASSWORD, settings, audit, now=START)
    assert session.role is Role.OPERATOR
    assert audit.entries == [
        (ANONYMOUS_ACTOR, AuditAction.SIGN_IN_FAILURE, "operator"),
        (ANONYMOUS_ACTOR, AuditAction.SIGN_IN_FAILURE, "operator"),
        ("operator", AuditAction.SIGN_IN_SUCCESS, "operator"),
    ]
    assert all(actor in AUDIT_ACTORS for actor, _, _ in audit.entries)
    recorded = repr(audit.entries)
    for typed in ("typed-user-name", "typed-pass-word", "site-admin", PASSWORD):
        assert typed not in recorded


def test_every_failure_up_to_the_lock_is_audited_and_refusals_are_not(settings):
    session = AuthSession()
    audit = AuditRecorder()
    for _ in range(MAX_FAILED_ATTEMPTS + 3):  # five failures, then three refusals
        sign_in_operator(session, USERNAME, WRONG_PASSWORD, settings, audit, now=START)
    failure = (ANONYMOUS_ACTOR, AuditAction.SIGN_IN_FAILURE, "operator")
    assert audit.entries == [failure] * MAX_FAILED_ATTEMPTS


def test_nothing_that_was_typed_reaches_messages_or_logs(settings, logged):
    typed_username, typed_password = "typed-user-name", "typed-pass-word"
    session = AuthSession()
    results = [  # five failures, then one refusal because the session is locked
        sign_in_operator(session, typed_username, typed_password, settings, now=START)
        for _ in range(MAX_FAILED_ATTEMPTS + 1)
    ]
    results.append(  # and one attempt where no operator account is set up
        sign_in_operator(AuthSession(), typed_username, typed_password, make_settings(), now=START)
    )
    everything = repr(results) + repr(logged)
    assert typed_username not in everything
    assert typed_password not in everything
    # The log holds event names and counts, nothing else.
    assert [event for event, _ in logged] == [
        *["sign_in_failure"] * (MAX_FAILED_ATTEMPTS - 1),
        "sign_in_locked_out",
        "sign_in_refused_locked",
        "sign_in_not_configured",
    ]
    assert all(type(value) is int for _, fields in logged for value in fields.values())


def test_sign_in_result_cannot_be_changed(settings):
    result = sign_in_operator(AuthSession(), USERNAME, PASSWORD, settings, now=START)
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.success = False


# --------------------------------------------------------------------------
# continue_as_guest and sign_out
# --------------------------------------------------------------------------


def test_continue_as_guest_needs_no_credentials():
    session = AuthSession()
    continue_as_guest(session, now=START)
    assert session.role is Role.GUEST
    assert session.last_activity == START


def test_continue_as_guest_keeps_the_lockout_and_the_run_counter(settings):
    session = AuthSession(live_runs_used=2)
    fail_sign_in(session, settings, times=MAX_FAILED_ATTEMPTS)
    continue_as_guest(session, now=START + 1)
    assert session.live_runs_used == 2
    assert seconds_until_unlock(session, now=START + 1) == LOCKOUT_SECONDS - 1
    # Operator sign-in stays locked, and the refused attempt leaves the guest a guest.
    assert not sign_in_operator(session, USERNAME, PASSWORD, settings, now=START + 1).success
    assert session.role is Role.GUEST


def test_failed_operator_sign_in_leaves_a_guest_signed_in(settings):
    session = AuthSession()
    continue_as_guest(session, now=START)
    fail_sign_in(session, settings, times=1)
    assert session.role is Role.GUEST
    assert session.failed_attempts == 1


def test_sign_out_goes_back_to_the_landing_screen(settings):
    session = AuthSession()
    sign_in_operator(session, USERNAME, PASSWORD, settings, now=START)
    sign_out(session)
    assert session.role is None
    assert not can_start_live_run(session)


def test_sign_out_keeps_failed_attempts_lockout_and_run_counter(settings):
    session = AuthSession()
    continue_as_guest(session, now=START)
    record_live_run(session)
    fail_sign_in(session, settings, times=2)
    sign_out(session)
    assert session.failed_attempts == 2
    assert session.live_runs_used == 1

    # Three more failures make five in total: signing out did not hand out new attempts.
    fail_sign_in(session, settings, times=MAX_FAILED_ATTEMPTS - 2)
    sign_out(session)
    assert seconds_until_unlock(session, now=START) == LOCKOUT_SECONDS


# --------------------------------------------------------------------------
# Guest quota
# --------------------------------------------------------------------------


def test_guest_may_start_three_live_runs_and_no_more():
    session = AuthSession()
    continue_as_guest(session, now=START)
    for used in range(GUEST_MAX_LIVE_RUNS):
        assert live_runs_left(session) == GUEST_MAX_LIVE_RUNS - used
        assert can_start_live_run(session)
        record_live_run(session)
    assert live_runs_left(session) == 0
    assert not can_start_live_run(session)


def test_signing_out_and_continuing_as_guest_again_does_not_reset_the_quota():
    session = AuthSession()
    continue_as_guest(session, now=START)
    for _ in range(GUEST_MAX_LIVE_RUNS):
        record_live_run(session)
    sign_out(session)
    continue_as_guest(session, now=START + 1)
    assert live_runs_left(session) == 0
    assert not can_start_live_run(session)


def test_operator_has_no_run_limit(settings):
    session = AuthSession()
    sign_in_operator(session, USERNAME, PASSWORD, settings, now=START)
    for _ in range(GUEST_MAX_LIVE_RUNS + 5):
        record_live_run(session)
    assert live_runs_left(session) is None
    assert can_start_live_run(session)

    # Back as a guest, the runs of this browser session still count (never below zero).
    sign_out(session)
    continue_as_guest(session, now=START + 1)
    assert live_runs_left(session) == 0
    assert not can_start_live_run(session)


def test_nobody_signed_in_cannot_start_a_live_run():
    session = AuthSession()
    assert live_runs_left(session) == 0
    assert not can_start_live_run(session)


# --------------------------------------------------------------------------
# Session timeout
# --------------------------------------------------------------------------


def test_operator_session_expires_after_thirty_idle_minutes(settings):
    session = AuthSession()
    sign_in_operator(session, USERNAME, PASSWORD, settings, now=START)
    assert not is_session_expired(session, now=START + SESSION_TIMEOUT_SECONDS)  # not yet
    assert is_session_expired(session, now=START + SESSION_TIMEOUT_SECONDS + 1)


def test_guest_and_signed_out_sessions_never_expire():
    much_later = START + 100 * SESSION_TIMEOUT_SECONDS
    guest = AuthSession()
    continue_as_guest(guest, now=START)
    assert not is_session_expired(guest, now=much_later)
    assert not is_session_expired(AuthSession(), now=much_later)


def test_touch_restarts_the_idle_timer(settings):
    session = AuthSession()
    sign_in_operator(session, USERNAME, PASSWORD, settings, now=START)
    touch(session, now=START + 1000)
    assert session.last_activity == START + 1000
    assert not is_session_expired(session, now=START + 1000 + SESSION_TIMEOUT_SECONDS)
    assert is_session_expired(session, now=START + 1001 + SESSION_TIMEOUT_SECONDS)


def test_touch_cannot_bring_an_expired_operator_session_back(settings):
    session = AuthSession()
    sign_in_operator(session, USERNAME, PASSWORD, settings, now=START)
    too_late = START + SESSION_TIMEOUT_SECONDS + 1
    touch(session, now=too_late)
    assert session.last_activity == START
    assert is_session_expired(session, now=too_late)

    # Signing in again starts a fresh session.
    assert sign_in_operator(session, USERNAME, PASSWORD, settings, now=too_late).success
    assert not is_session_expired(session, now=too_late)


def test_real_clock_is_used_when_now_is_not_given(settings, monkeypatch):
    # Replace the "time" module that auth uses, so the real clock stands still at START.
    monkeypatch.setattr(auth, "time", types.SimpleNamespace(time=lambda: START))
    session = AuthSession(locked_until=START + 10)
    assert seconds_until_unlock(session) == 10
    continue_as_guest(session)
    assert session.last_activity == START

    session = AuthSession()
    assert sign_in_operator(session, USERNAME, PASSWORD, settings).success
    assert session.last_activity == START
    session.last_activity = START - SESSION_TIMEOUT_SECONDS - 1
    assert is_session_expired(session)
    session.last_activity = START - 5
    touch(session)
    assert session.last_activity == START
