"""Create the password hash for the operator account.

Run it in a terminal, from the project folder::

    python make_password_hash.py

The script asks for the new password twice (what you type stays invisible) and
prints an argon2id hash of it. That hash is the value of the setting
``OPERATOR_PASSWORD_HASH``. The app only ever stores and compares the hash, so
the password itself never has to be written into a file.

The password is deliberately not accepted as a command-line argument:
arguments are saved in the shell history and are visible to other programs.
"""

import getpass
import warnings
from collections.abc import Callable

from opspilot.auth import MAX_CREDENTIAL_LENGTH, hash_password

MIN_PASSWORD_LENGTH = 12

_INSTRUCTIONS = """
Password hash created. The password itself was not saved anywhere.

Local development: put this line into the .env file in the project folder.
Keep the single quotes, because the hash contains $ signs.

OPERATOR_PASSWORD_HASH='{password_hash}'

Streamlit Community Cloud: put this line into the Secrets of the app.

OPERATOR_PASSWORD_HASH = '{password_hash}'

Set OPERATOR_USERNAME in the same place, then restart the app.
Keep the hash private as well: never commit it to git.
"""


def main(
    getpass_fn: Callable[[str], str] = getpass.getpass,
    output: Callable[[str], object] = print,
) -> int:
    """Ask for a new operator password and print its hash with instructions.

    Args:
        getpass_fn: reads one line of typing without showing it (tests pass a fake).
        output: prints one piece of text (tests pass a fake).

    Returns:
        The exit code of the script: 0 when a hash was printed, otherwise 1.
    """
    output(f"Choose the operator password (at least {MIN_PASSWORD_LENGTH} characters).")
    output("What you type is not shown on the screen.")
    try:
        password, repeated = _ask_twice(getpass_fn)
    except getpass.GetPassWarning:
        output(
            "This terminal cannot hide what you type, so nothing was read. "
            "Please run the script in a normal terminal window."
        )
        return 1

    problem = _find_problem(password, repeated)
    if problem is not None:
        output(f"{problem} No hash was created. Please run the script again.")
        return 1

    output(_INSTRUCTIONS.format(password_hash=hash_password(password)))
    return 0


def _ask_twice(getpass_fn: Callable[[str], str]) -> tuple[str, str]:
    """Ask for the password two times, without showing what is typed.

    Raises:
        getpass.GetPassWarning: the terminal cannot hide the typing.
    """
    with warnings.catch_warnings():
        # Without a real terminal, getpass only warns and then shows the password
        # while it is typed. Turning that warning into an error stops the script
        # before anything is read.
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass_fn("New operator password: "), getpass_fn("Repeat the password: ")


def _find_problem(password: str, repeated: str) -> str | None:
    """Return why the typed password cannot be used, or None when it is fine."""
    if password != repeated:
        return "The two passwords are not the same."
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"The password needs at least {MIN_PASSWORD_LENGTH} characters."
    if len(password) > MAX_CREDENTIAL_LENGTH:
        # The sign-in form refuses longer input, so such a password could never be used.
        return f"The password can have at most {MAX_CREDENTIAL_LENGTH} characters."
    return None


if __name__ == "__main__":
    raise SystemExit(main())
