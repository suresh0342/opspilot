"""Validation of uploaded log files.

An uploaded file comes from outside, so nothing about it is trusted: not its
name, not its size and not its content.

* ``validate_upload`` checks a file and returns its text.
* ``safe_filename`` turns the file's name into a harmless single-line string.

Every rejection raises ``UploadError`` with a friendly message that says what
to do. The message never repeats the file's name or any of its content.
"""

import os.path

from opspilot.errors import UploadError
from opspilot.models import Role

ALLOWED_EXTENSIONS: tuple[str, ...] = (".log", ".txt")

_BYTES_PER_MB = 1024 * 1024

# The largest upload per role. Guests get a small limit, operators a larger one.
MAX_UPLOAD_BYTES: dict[Role, int] = {
    Role.GUEST: 1 * _BYTES_PER_MB,
    Role.OPERATOR: 5 * _BYTES_PER_MB,
}

MAX_FILENAME_LENGTH = 120

# Used when a file name contains nothing usable.
_FALLBACK_FILENAME = "upload.log"


def max_upload_bytes(role: Role) -> int:
    """Return the largest upload, in bytes, that ``role`` may send."""
    return MAX_UPLOAD_BYTES[role]


def safe_filename(name: str) -> str:
    """Turn the name of an uploaded file into a harmless single-line string.

    The name is chosen by whoever uploads the file, and it is later shown in
    the UI, stored in the database and sent to Slack and JIRA. This function:

    * keeps only the last path component (forward and backward slashes both
      count as separators),
    * turns every kind of whitespace into single spaces,
    * removes control characters and other invisible characters,
    * cuts the name to ``MAX_FILENAME_LENGTH`` characters but keeps the extension,
    * returns ``upload.log`` when nothing usable is left.

    The result is meant for display and storage, not for building file paths.
    It is still untrusted text, so escape it wherever it is put into HTML,
    markdown or a Slack message.
    """
    return _tidy_filename(name) or _FALLBACK_FILENAME


def validate_upload(filename: str, data: bytes, role: Role) -> str:
    """Check an uploaded file and return its text.

    The checks run in this order and stop at the first problem: allowed
    extension, not empty, size within the limit of the role, no binary
    content, valid UTF-8, not only blank space.

    Args:
        filename: the file name sent by the browser (untrusted).
        data: the raw bytes of the file (untrusted).
        role: who is uploading; this decides the size limit.

    Returns:
        The text of the file, without a byte-order mark and with every line
        ending turned into a plain newline.

    Raises:
        UploadError: the file was rejected. Its ``user_message`` says why and
            what to do, and never contains anything from the file.
    """
    if not _tidy_filename(filename).lower().endswith(ALLOWED_EXTENSIONS):
        allowed = " or ".join(ALLOWED_EXTENSIONS)
        raise UploadError(
            f"Only {allowed} files can be analysed. If your log is plain text, "
            f"rename it so that its name ends in {allowed}."
        )
    if not data:
        raise UploadError("This file is empty. Please choose a log file that has content.")
    if len(data) > max_upload_bytes(role):
        raise UploadError(_too_large_message(role))
    # Text never contains NUL bytes. Binary files do, and so does UTF-16 text.
    if b"\x00" in data:
        raise UploadError(
            "This file contains binary data, so it cannot be read as a plain-text log. "
            "Please upload a text file saved as UTF-8."
        )
    try:
        # "utf-8-sig" is UTF-8 that also accepts, and removes, a byte-order mark at the start.
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        # "from None" leaves out the original error, because it quotes bytes of the file.
        raise UploadError(
            "This file is not valid UTF-8 text. "
            "Please save it with UTF-8 encoding and upload it again."
        ) from None
    if not text.strip():
        raise UploadError(
            "This file contains only blank space. Please choose a log file that has content."
        )
    # Windows (\r\n) and old Mac (\r) line endings become \n, so that every
    # later step only has to deal with one kind.
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _tidy_filename(name: str) -> str:
    """Return the cleaned-up file name, or an empty string when nothing usable is left."""
    # A browser may send a whole path. Keep what follows the last "/" or "\".
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    # Tabs, line breaks and exotic spaces all become a plain space ...
    name = "".join(" " if char.isspace() else char for char in name)
    # ... and everything else that cannot be printed is dropped. That covers
    # control characters and invisible ones such as the "right-to-left
    # override", which can make a name ending in "gol.exe" look like "exe.log".
    name = "".join(char for char in name if char.isprintable())
    # Runs of spaces shrink to one space, and spaces at both ends go away.
    name = " ".join(name.split())
    # A name made only of dots ("." and "..") means a folder, not a file.
    if not name.strip("."):
        return ""
    return _shorten(name)


def _shorten(name: str) -> str:
    """Cut ``name`` to ``MAX_FILENAME_LENGTH`` characters, keeping its extension."""
    if len(name) <= MAX_FILENAME_LENGTH:
        return name
    stem, extension = os.path.splitext(name)
    room_for_stem = MAX_FILENAME_LENGTH - len(extension)
    if room_for_stem < 1:
        # The "extension" alone fills the limit, so it is not a real one: cut plainly.
        return name[:MAX_FILENAME_LENGTH].rstrip()
    return stem[:room_for_stem].rstrip() + extension


def _too_large_message(role: Role) -> str:
    """Explain the size limit of ``role``, in megabytes."""
    limit_mb = max_upload_bytes(role) // _BYTES_PER_MB
    if role == Role.GUEST:
        # A guest has a second way out: operators may upload larger files.
        operator_mb = max_upload_bytes(Role.OPERATOR) // _BYTES_PER_MB
        return (
            f"This file is larger than the {limit_mb} MB limit for guests. Upload a smaller "
            f"part of the log, or sign in as operator to upload up to {operator_mb} MB."
        )
    return (
        f"This file is larger than the {limit_mb} MB limit. "
        "Please upload a smaller part of the log."
    )
