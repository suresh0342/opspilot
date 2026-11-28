"""Tests for upload validation and for cleaning uploaded file names."""

import pytest

from opspilot.errors import UploadError
from opspilot.models import Role
from opspilot.uploads import (
    ALLOWED_EXTENSIONS,
    MAX_FILENAME_LENGTH,
    MAX_UPLOAD_BYTES,
    max_upload_bytes,
    safe_filename,
    validate_upload,
)

MB = 1024 * 1024
LOG_TEXT = "2026-11-20T02:14:07Z ERROR [orders-api] connection pool exhausted\n"
LOG_BYTES = LOG_TEXT.encode()
# A marker that stands for "content of the uploaded file". It must never show up in a message.
MARKER = b"TOP-SECRET-LINE-FROM-THE-LOG"


def rejection(filename, data, role=Role.GUEST) -> str:
    """Return the friendly message of the ``UploadError`` that an upload causes."""
    with pytest.raises(UploadError) as caught:
        validate_upload(filename, data, role)
    return caught.value.user_message


# --------------------------------------------------------------------------
# Limits
# --------------------------------------------------------------------------


def test_limits_match_the_product_rules():
    assert ALLOWED_EXTENSIONS == (".log", ".txt")
    assert max_upload_bytes(Role.GUEST) == 1 * MB
    assert max_upload_bytes(Role.OPERATOR) == 5 * MB
    assert set(MAX_UPLOAD_BYTES) == set(Role)  # every role has a limit
    assert MAX_FILENAME_LENGTH == 120


# --------------------------------------------------------------------------
# validate_upload: what is accepted
# --------------------------------------------------------------------------


def test_valid_log_file_is_returned_as_text():
    assert validate_upload("app.log", LOG_BYTES, Role.GUEST) == LOG_TEXT


@pytest.mark.parametrize(
    "filename",
    [
        "notes.txt",
        "APP.LOG",
        "Mixed.TxT",
        "/var/log/nginx/error.log",
        "C:\\logs\\app.log",
        "my app (copy).log",
        ".log",
        pytest.param("x" * 500 + ".log", id="500-character name"),
    ],
)
def test_allowed_extensions_are_accepted_in_any_case(filename):
    assert validate_upload(filename, LOG_BYTES, Role.GUEST) == LOG_TEXT


@pytest.mark.parametrize("filename", ["app.log  ", "app.log\n", "notes.txt\N{ZERO WIDTH SPACE}"])
def test_extension_is_checked_on_the_cleaned_name(filename):
    # The app shows and stores the cleaned name ("app.log"), so that name counts.
    assert validate_upload(filename, LOG_BYTES, Role.GUEST) == LOG_TEXT


def test_utf8_byte_order_mark_is_accepted_and_removed():
    assert validate_upload("app.log", b"\xef\xbb\xbf" + LOG_BYTES, Role.GUEST) == LOG_TEXT


def test_line_endings_become_plain_newlines():
    data = b"windows\r\nold mac\runix\nblank line follows\r\n\r\nend"
    expected = "windows\nold mac\nunix\nblank line follows\n\nend"
    assert validate_upload("app.log", data, Role.GUEST) == expected


def test_non_ascii_text_is_kept():
    text = "Größe überschritten \N{FIRE} 日本語\n"
    assert validate_upload("app.log", text.encode(), Role.GUEST) == text


@pytest.mark.parametrize("role", list(Role))
def test_file_of_exactly_the_limit_passes_and_one_byte_more_fails(role):
    limit = max_upload_bytes(role)
    assert len(validate_upload("app.log", b"a" * limit, role)) == limit
    assert f"{limit // MB} MB" in rejection("app.log", b"a" * (limit + 1), role)


def test_operators_may_upload_files_that_are_too_large_for_guests():
    data = b"a" * (2 * MB)
    assert len(validate_upload("app.log", data, Role.OPERATOR)) == 2 * MB
    assert "1 MB" in rejection("app.log", data, Role.GUEST)


# --------------------------------------------------------------------------
# validate_upload: what is rejected, and how
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "filename",
    [
        "app.exe",
        "archive.zip",
        "app.log.gz",
        "app.log.1",  # a rotated log: the message says to rename it
        "applog",
        "log",
        "app.log.",
        "evil\N{RIGHT-TO-LEFT OVERRIDE}gol.exe",  # shown by some programs as "evilexe.log"
        "../../etc/passwd",
        "",
        "   ",
        "..",
    ],
)
def test_other_extensions_are_rejected(filename):
    message = rejection(filename, LOG_BYTES)
    assert message.startswith("Only .log or .txt files can be analysed.")
    assert "rename" in message  # says what to do


def test_empty_file_is_rejected():
    assert rejection("app.log", b"") == (
        "This file is empty. Please choose a log file that has content."
    )


def test_guest_size_message_names_the_limit_and_the_operator_limit():
    message = rejection("app.log", b"a" * (1 * MB + 1), Role.GUEST)
    assert "larger than the 1 MB limit for guests" in message
    assert "sign in as operator to upload up to 5 MB" in message


def test_operator_size_message_names_the_limit_only():
    message = rejection("app.log", b"a" * (5 * MB + 1), Role.OPERATOR)
    assert "larger than the 5 MB limit" in message
    assert "smaller part of the log" in message  # says what to do
    assert "sign in" not in message


@pytest.mark.parametrize(
    "data",
    [
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",  # the start of a PNG image
        b"line one\nline two\x00\n",
        LOG_TEXT.encode("utf-16"),  # UTF-16 text is full of NUL bytes
    ],
)
def test_binary_content_is_rejected(data):
    message = rejection("app.log", data)
    assert "binary data" in message
    assert "saved as UTF-8" in message  # says what to do


@pytest.mark.parametrize(
    "data",
    [
        "café ist geschlossen\n".encode("latin-1"),
        b"\xff\xfe\xfd",
        LOG_BYTES + b"\xc3",  # a multi-byte character that is cut off
    ],
)
def test_text_that_is_not_utf8_is_rejected(data):
    message = rejection("app.log", data)
    assert "not valid UTF-8" in message
    assert "save it with UTF-8 encoding" in message  # says what to do


@pytest.mark.parametrize(
    "data", [b" ", b"\n\n\n", b" \t\r\n \n", b"\xef\xbb\xbf", b"\xef\xbb\xbf\n"]
)
def test_file_with_only_blank_space_is_rejected(data):
    assert "only blank space" in rejection("app.log", data)


def test_every_rejection_has_its_own_message():
    messages = [
        rejection("app.exe", LOG_BYTES),
        rejection("app.log", b""),
        rejection("app.log", b"a" * (1 * MB + 1), Role.GUEST),
        rejection("app.log", b"a" * (5 * MB + 1), Role.OPERATOR),
        rejection("app.log", b"\x00"),
        rejection("app.log", b"\xff"),
        rejection("app.log", b"\n"),
    ]
    assert len(set(messages)) == len(messages)


def test_checks_run_in_the_documented_order():
    too_large = b"\x00" * (1 * MB + 1)
    assert "Only .log or .txt" in rejection("app.exe", b"")  # extension before "empty"
    assert "empty" in rejection("app.log", b"")
    assert "larger than" in rejection("app.log", too_large)  # size before "binary"
    assert "binary data" in rejection("app.log", b"\x00\xff")  # binary before "not UTF-8"
    assert "not valid UTF-8" in rejection("app.log", b" \xff ")  # encoding before "blank"


def test_messages_never_repeat_the_file_name_or_the_file_content():
    hostile_name = "<script>alert(1)</script>.exe"
    messages = [
        rejection(hostile_name, MARKER),
        rejection("app.log", MARKER * (1 * MB // len(MARKER) + 1)),  # too large
        rejection("app.log", MARKER + b"\x00"),  # binary
        rejection("app.log", MARKER + b"\xff"),  # not UTF-8
    ]
    for message in messages:
        assert MARKER.decode() not in message
        assert "script" not in message


def test_decoding_error_with_bytes_of_the_file_is_not_attached_to_the_upload_error():
    with pytest.raises(UploadError) as caught:
        validate_upload("app.log", MARKER + b"\xff", Role.GUEST)
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__  # a traceback shows only the friendly error


# --------------------------------------------------------------------------
# safe_filename
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("app.log", "app.log"),
        ("../../etc/passwd", "passwd"),
        ("C:\\x\\y.log", "y.log"),
        ("/var/log/nginx/error.log", "error.log"),
        ("mixed/separators\\app.txt", "app.txt"),
        ("  spaced   out \t name.log  ", "spaced out name.log"),
        ("line\nbreak\r\n.log", "line break .log"),
        ("nul\x00and\x1bescape\x7f.log", "nulandescape.log"),
        ("evil\N{RIGHT-TO-LEFT OVERRIDE}gol.exe", "evilgol.exe"),
        ("zero\N{ZERO WIDTH SPACE}width\N{ZERO WIDTH NO-BREAK SPACE}.log", "zerowidth.log"),
        ("no\N{NO-BREAK SPACE}break\N{IDEOGRAPHIC SPACE}space.log", "no break space.log"),
        # Real letters and emoji are not touched.
        ("größe \N{FIRE}.log", "größe \N{FIRE}.log"),
    ],
)
def test_safe_filename_cleans_hostile_names(raw, expected):
    assert safe_filename(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "/",
        "\\",
        "logs/",
        ".",
        "..",
        "...",
        "../..",
        "\x00\x01\x02",
        "\N{RIGHT-TO-LEFT OVERRIDE}\N{ZERO WIDTH SPACE}",
        "\n",
    ],
)
def test_safe_filename_falls_back_when_nothing_usable_is_left(raw):
    assert safe_filename(raw) == "upload.log"


def test_long_names_are_cut_but_keep_their_extension():
    assert safe_filename("a" * 500 + ".log") == "a" * (MAX_FILENAME_LENGTH - 4) + ".log"


def test_long_names_without_a_real_extension_are_simply_cut():
    assert safe_filename("b" * 500) == "b" * MAX_FILENAME_LENGTH
    assert safe_filename("c." + "d" * 500) == "c." + "d" * (MAX_FILENAME_LENGTH - 2)


def test_name_of_exactly_the_maximum_length_is_not_changed():
    name = "e" * (MAX_FILENAME_LENGTH - 4) + ".txt"
    assert safe_filename(name) == name


@pytest.mark.parametrize(
    "raw",
    [
        "../../etc/passwd",
        "C:\\x\\y.log",
        "tab\tand\nnewline\r\n.log",
        "\x00\x07\x1b[31mred\x1b[0m.log",
        "evil\N{RIGHT-TO-LEFT OVERRIDE}gol.exe",
        pytest.param("f" * 500, id="500 characters, no extension"),
        pytest.param("g" * 500 + ".log", id="500 characters and .log"),
        pytest.param("word " * 100 + ".txt", id="100 words and .txt"),
        pytest.param("h." + "i" * 500, id="500-character extension"),
        "\N{LINE SEPARATOR}line\N{PARAGRAPH SEPARATOR}separators\x85.log",
        "",
    ],
)
def test_result_is_always_a_tame_single_line_name(raw):
    name = safe_filename(raw)
    assert name  # never empty
    assert len(name) <= MAX_FILENAME_LENGTH
    assert "/" not in name
    assert "\\" not in name
    assert name.isprintable()  # no control characters, no invisible ones, no line breaks
    assert name == " ".join(name.split())  # no spaces at the ends, no repeated spaces
    assert safe_filename(name) == name  # cleaning it again changes nothing
