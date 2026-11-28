"""Sign-in, lockout, session timeout and the guest quota.

OpsPilot has two kinds of users:

* a **guest** enters with one click and may start a few live analyses,
* the **operator** signs in with a username and a password.

There is exactly one operator account. It comes from the settings
``OPERATOR_USERNAME`` and ``OPERATOR_PASSWORD_HASH``: nobody can register and
there is no password reset. The password itself is stored nowhere. Only a
salted argon2id hash of it exists, made with ``make_password_hash.py``.

This module is plain Python and does not import Streamlit, so every rule can
be unit-tested. The UI keeps one ``AuthSession`` per browser session and calls
the functions below. Functions that need the current time accept ``now`` (unix
time), so tests can move the clock instead of sleeping.
"""

import functools
import hmac
import logging
import math
import secrets
import time
from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, VerifyMismatchError

from opspilot.audit import ANONYMOUS_ACTOR, AuditAction, AuditFn, no_audit
from opspilot.config import Settings
from opspilot.logging_setup import get_logger, log_event
from opspilot.models import Role

logger = get_logger(__name__)

# --------------------------------------------------------------------------
# Limits
# --------------------------------------------------------------------------

MAX_FAILED_ATTEMPTS = 5  # failed operator sign-ins before the session is locked
LOCKOUT_SECONDS = 300  # how long a lock lasts (5 minutes)
SESSION_TIMEOUT_SECONDS = 30 * 60  # an idle operator session ends after 30 minutes
GUEST_MAX_LIVE_RUNS = 3  # live analyses a guest may start per session
# Longer usernames or passwords are refused before any hashing happens. argon2
# is slow on purpose, so hashing huge inputs would let anyone keep the server busy.
MAX_CREDENTIAL_LENGTH = 256

# The "target" column of every sign-in audit entry: the operator account. It is
# a fixed word on purpose, because what the visitor typed is never recorded.
_SIGN_IN_TARGET = "operator"

# The same text for a wrong username and a wrong password, so the message does
# not tell an attacker which of the two was right.
_WRONG_CREDENTIALS = "Wrong username or password."

# One hasher for the whole app, with the library's default settings (argon2id
# and the recommended cost). Checking a password reads the cost from the stored
# hash, so this object can check hashes of any cost.
_HASHER = PasswordHasher()


# --------------------------------------------------------------------------
# Session state
# --------------------------------------------------------------------------


@dataclass
class AuthSession:
    """Sign-in state of one browser session."""

    role: Role | None = None  # None = not signed in (landing screen)
    failed_attempts: int = 0  # failed operator sign-ins since the last success or lock
    locked_until: float = 0.0  # unix time; 0.0 = not locked
    last_activity: float = 0.0  # unix time of the last user action
    live_runs_used: int = 0  # live analyses started in this session


@dataclass(frozen=True)
class SignInResult:
    """The outcome of one operator sign-in attempt."""

    success: bool
    message: str  # friendly text for the UI; never contains what the visitor typed


# --------------------------------------------------------------------------
# Passwords
# --------------------------------------------------------------------------


def hash_password(password: str) -> str:
    """Return a salted argon2id hash of ``password``.

    Every call uses a new random salt, so hashing the same password twice
    gives two different hashes. ``make_password_hash.py`` uses this function
    to create the value for ``OPERATOR_PASSWORD_HASH``.
    """
    return _HASHER.hash(password)


@functools.cache
def _dummy_hash() -> str:
    """Return the hash of a random password that nobody knows.

    A password is checked against this hash whenever the operator's own hash
    must not be used: the username is wrong, or no operator account is set
    up. It is made by ``hash_password`` like the operator's hash, so the check
    takes just as long as a real one. It simply never succeeds.

    The hash is made on first use and then reused (``functools.cache``),
    because making a hash is as slow as checking one.
    """
    return hash_password(secrets.token_urlsafe(32))


def _utf8(text: str) -> bytes:
    """Encode ``text`` as UTF-8 bytes. Unlike a plain ``str.encode`` this cannot fail.

    "surrogatepass" also encodes the rare broken characters (lone surrogates)
    that strict UTF-8 refuses, so odd input cannot crash a sign-in attempt.
    """
    return text.encode("utf-8", errors="surrogatepass")


def _password_matches(password_hash: str, password: str) -> bool:
    """Run one argon2 verification of ``password`` against ``password_hash``.

    A stored value that is damaged, or not an argon2 hash at all, counts as
    "wrong password": this function never raises.
    """
    try:
        return _HASHER.verify(password_hash, _utf8(password))
    except VerifyMismatchError:
        return False  # the ordinary case: the hash is fine, the password is wrong
    except (Argon2Error, ValueError):
        # argon2 could not use the stored value (Argon2Error), or it is not an
        # argon2 hash at all (the library reports that as a ValueError). Nobody
        # can sign in until the setting is fixed, so leave a hint in the log.
        log_event(logger, "operator_password_hash_unusable", level=logging.ERROR)
        return False


def verify_operator_credentials(username: str, password: str, settings: Settings) -> bool:
    """Check a username and password against the configured operator account.

    Neither the result nor the time this takes shows *which* part was wrong:

    * One argon2 verification always runs. The password is checked against
      the operator's hash when the username is right, and against a dummy
      hash when the username is wrong or no operator account is set up. Both
      take the same time, so a wrong username costs as much as a wrong password.
    * The usernames are compared with ``hmac.compare_digest``, which takes
      the same time wherever the first difference is.
    * Both checks are finished before their results are combined.

    This function only checks. It does not count failed attempts, so the UI
    must call ``sign_in_operator``, which adds the lockout and the audit log.

    Args:
        username: the username the visitor typed.
        password: the password the visitor typed.
        settings: the app settings that hold the operator account.

    Returns:
        True only when an operator account is set up and both values match.
        A damaged stored hash gives False; this function never raises.
    """
    # Checked first, so that over-long input is never hashed (see MAX_CREDENTIAL_LENGTH).
    if len(username) > MAX_CREDENTIAL_LENGTH or len(password) > MAX_CREDENTIAL_LENGTH:
        return False

    # The dummy hash is fetched on every call, needed or not. The very first
    # call has to make it, and that extra time must not depend on the username.
    dummy_hash = _dummy_hash()
    stored_hash = settings.operator_password_hash
    # Without a hash in the settings, the dummy hash stands in for it.
    operator_hash = dummy_hash if stored_hash is None else stored_hash.get_secret_value()

    # Below, "&" is used instead of "and". "and" skips its right side when the
    # left side is False; "&" always evaluates both sides and uses both.

    # Without an operator account no username is right.
    username_ok = settings.operator_sign_in_configured & hmac.compare_digest(
        _utf8(username), _utf8(settings.operator_username or "")
    )
    # The operator's hash is only used for the right username. Every other
    # attempt is checked against the dummy hash, which no password matches.
    password_ok = _password_matches(operator_hash if username_ok else dummy_hash, password)
    return username_ok & password_ok


# --------------------------------------------------------------------------
# Signing in and out
# --------------------------------------------------------------------------


def sign_in_operator(
    session: AuthSession,
    username: str,
    password: str,
    settings: Settings,
    audit: AuditFn = no_audit,
    *,
    now: float | None = None,
) -> SignInResult:
    """Try to sign the session in as operator.

    The steps, in order:

    1. A locked session is refused straight away. The password is not looked
       at and the lock is not made longer.
    2. Without an operator account there is nothing to check, so the visitor
       is told that operator sign-in is not set up. Nothing is counted.
    3. The credentials are checked. Success turns the session into an operator
       session. A failure is counted, and when the count reaches
       ``MAX_FAILED_ATTEMPTS`` the session is locked for ``LOCKOUT_SECONDS``.

    What the visitor typed never appears in the returned message, in the
    audit log or in the application log.

    Args:
        session: the sign-in state of the browser session (changed in place).
        username: the username the visitor typed.
        password: the password the visitor typed.
        settings: the app settings that hold the operator account.
        audit: records sign-in successes and failures in the audit log.
        now: the current unix time; only tests pass it.

    Returns:
        Whether the sign-in worked, with a friendly message for the UI.
    """
    now = _current_time(now)

    seconds_left = seconds_until_unlock(session, now=now)
    if seconds_left > 0:
        log_event(logger, "sign_in_refused_locked", seconds_left=seconds_left)
        return SignInResult(
            success=False,
            message="Too many failed sign-in attempts. "
            f"Please try again in {_wait_text(seconds_left)}.",
        )

    if not settings.operator_sign_in_configured:
        log_event(logger, "sign_in_not_configured")
        return SignInResult(
            success=False,
            message="Operator sign-in is not set up for this app. You can continue as guest.",
        )

    if verify_operator_credentials(username, password, settings):
        session.role = Role.OPERATOR
        session.failed_attempts = 0
        session.locked_until = 0.0
        session.last_activity = now
        audit(Role.OPERATOR.value, AuditAction.SIGN_IN_SUCCESS, _SIGN_IN_TARGET)
        log_event(logger, "sign_in_success")
        return SignInResult(success=True, message="Signed in as operator.")

    session.failed_attempts += 1
    audit(ANONYMOUS_ACTOR, AuditAction.SIGN_IN_FAILURE, _SIGN_IN_TARGET)
    attempts_left = MAX_FAILED_ATTEMPTS - session.failed_attempts
    if attempts_left > 0:
        log_event(logger, "sign_in_failure", level=logging.WARNING, attempts_left=attempts_left)
        return SignInResult(
            success=False,
            message=f"{_WRONG_CREDENTIALS} {_count(attempts_left, 'attempt')} left.",
        )

    # Too many failures: lock the session. The counter starts again from zero,
    # so there are MAX_FAILED_ATTEMPTS new attempts once the lock has ended.
    session.locked_until = now + LOCKOUT_SECONDS
    session.failed_attempts = 0
    log_event(logger, "sign_in_locked_out", level=logging.WARNING, lockout_seconds=LOCKOUT_SECONDS)
    return SignInResult(
        success=False,
        message=f"{_WRONG_CREDENTIALS} Operator sign-in is now locked "
        f"for {_wait_text(LOCKOUT_SECONDS)}.",
    )


def continue_as_guest(session: AuthSession, *, now: float | None = None) -> None:
    """Enter the app as a guest. No credentials are needed.

    Only the role and the activity time change. A running lockout and the
    number of live runs already used stay exactly as they are.
    """
    session.role = Role.GUEST
    session.last_activity = _current_time(now)
    log_event(logger, "guest_session_started")


def sign_out(session: AuthSession) -> None:
    """Go back to the landing screen.

    The lockout, the failed-attempt counter and the live-run counter are kept
    on purpose. Otherwise signing out and continuing as guest again would be
    an easy way to reset the lockout or the guest quota.
    """
    session.role = None
    log_event(logger, "sign_out")


def seconds_until_unlock(session: AuthSession, *, now: float | None = None) -> int:
    """Return how many seconds operator sign-in stays locked (0 = not locked).

    Parts of a second are rounded up, so 0 really means that the lock is over.
    """
    return max(0, math.ceil(session.locked_until - _current_time(now)))


# --------------------------------------------------------------------------
# Session timeout
# --------------------------------------------------------------------------


def is_session_expired(session: AuthSession, *, now: float | None = None) -> bool:
    """Return True when an operator session has been idle for too long.

    Only operator sessions expire: a guest has no special rights that an
    unattended browser could give away. The UI should call ``sign_out`` when
    this returns True.
    """
    idle_seconds = _current_time(now) - session.last_activity
    return session.role == Role.OPERATOR and idle_seconds > SESSION_TIMEOUT_SECONDS


def touch(session: AuthSession, *, now: float | None = None) -> None:
    """Record that the user just did something, which restarts the idle timer.

    An operator session that has already expired is left alone. A late click
    therefore cannot bring it back to life, whether the UI calls ``touch``
    before or after ``is_session_expired``.
    """
    now = _current_time(now)
    if not is_session_expired(session, now=now):
        session.last_activity = now


# --------------------------------------------------------------------------
# Guest quota for live analysis
# --------------------------------------------------------------------------


def can_start_live_run(session: AuthSession) -> bool:
    """Return True when the session may start one more live analysis."""
    runs_left = live_runs_left(session)
    return runs_left is None or runs_left > 0


def record_live_run(session: AuthSession) -> None:
    """Count one live analysis. Call it when a run is started.

    Runs are counted for every role, but only guests have a limit.
    """
    session.live_runs_used += 1


def live_runs_left(session: AuthSession) -> int | None:
    """Return how many live analyses the session may still start.

    Returns:
        ``None`` for an operator (no limit), the rest of the quota for a
        guest, and 0 when nobody is signed in.
    """
    if session.role == Role.OPERATOR:
        return None
    if session.role == Role.GUEST:
        return max(0, GUEST_MAX_LIVE_RUNS - session.live_runs_used)
    return 0


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------


def _current_time(now: float | None) -> float:
    """Return ``now``, or the real current unix time when ``now`` is None."""
    return time.time() if now is None else now


def _count(number: int, noun: str) -> str:
    """Return a number with its noun in the singular or plural: '1 attempt', '4 attempts'."""
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def _wait_text(seconds: int) -> str:
    """Describe a waiting time: in seconds below one minute, else in minutes (rounded up)."""
    if seconds < 60:
        return _count(seconds, "second")
    return _count(math.ceil(seconds / 60), "minute")
