"""Step 0 of the pipeline: turn raw log text into grouped errors. No LLM is used.

What happens here:

1. Every line is parsed with regular expressions into a timestamp, a level,
   a service and a message. Several common log layouts are supported.
2. Lines that report a problem (WARN, ERROR, FATAL) are grouped by
   "signature": the message with its variable parts (numbers, IDs,
   addresses) replaced by placeholders. Ten thousand copies of the same
   error become one group with a count and a first/last seen time.
3. The result is capped so that even a huge file produces a small, bounded
   input for the LLM.

The log text is untrusted input. This module only reads it as data: it never
executes anything from it, and the regular expressions are anchored and simple
so that a hostile line cannot make parsing slow.
"""

import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from http import HTTPStatus

from opspilot.models import ErrorGroup, PreprocessResult

MAX_LINES = 20_000  # lines analysed; later lines are ignored
MAX_LINE_LENGTH = 2_000  # longer lines are cut before parsing
MAX_GROUPS = 40  # groups handed to the LLM
MAX_SAMPLE_LINES = 3  # raw lines kept per group as evidence
MAX_SAMPLE_LENGTH = 500  # characters kept of each evidence line
MAX_SIGNATURE_LENGTH = 160
MAX_PROMPT_CHARS = 32_000  # size budget for all groups together (about 8,000 tokens)

# Levels that count as "a problem", most serious first. Only these are grouped.
PROBLEM_LEVELS: tuple[str, ...] = ("FATAL", "ERROR", "WARN")

# Every spelling of a level that we understand, mapped to one of five names.
_LEVEL_NAMES: dict[str, str] = {
    "TRACE": "DEBUG",
    "DEBUG": "DEBUG",
    "INFO": "INFO",
    "NOTICE": "INFO",
    "NORMAL": "INFO",  # Kubernetes event type
    "WARN": "WARN",
    "WARNING": "WARN",
    "ERROR": "ERROR",
    "ERR": "ERROR",
    "SEVERE": "ERROR",
    "FATAL": "FATAL",
    "CRITICAL": "FATAL",
    "CRIT": "FATAL",
    "ALERT": "FATAL",
    "EMERG": "FATAL",
    "PANIC": "FATAL",
    # klog (kubelet) uses one letter.
    "I": "INFO",
    "W": "WARN",
    "E": "ERROR",
    "F": "FATAL",
}

# --------------------------------------------------------------------------
# Line formats. Each pattern is anchored at the start of the line (^).
# --------------------------------------------------------------------------

_ISO_TIME = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
_DATE_TIME = r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}[,.]\d{3}"

# Mule / log4j layout, level first:
#   ERROR 2026-11-24 02:14:07,113 [[MuleRuntime].uber.07: [orders-api].flow.BLOCKING @5c2e1a9f]
#   [processor: flow/processors/0; event: 7f3c...] org.mule.SftpClient: message
_MULE = re.compile(
    rf"^(?P<level>[A-Z]+)\s+(?P<time>{_DATE_TIME})\s+\[(?P<thread>.*?)\]\s+"
    r"(?:\[processor:[^\]]*\]\s+)?(?P<logger>[\w.$]+):\s+(?P<message>.*)$"
)
# The application name inside a Mule thread name: "[orders-api]." but not "[MuleRuntime].".
_MULE_APPLICATION = re.compile(r"\[(?!MuleRuntime\])([\w.-]+)\]\.")

# Generic:  2026-11-24T08:00:01.123Z INFO [inventory-service] message
_GENERIC_ISO = re.compile(
    rf"^(?P<time>{_ISO_TIME})\s+(?P<level>[A-Za-z]+)\s+\[(?P<service>[^\]]+)\]\s+(?P<message>.*)$"
)
# Generic:  2026-11-24 08:00:01,123 INFO [inventory-service] message
_GENERIC_DATE_TIME = re.compile(
    rf"^(?P<time>{_DATE_TIME})\s+(?P<level>[A-Za-z]+)\s+\[(?P<service>[^\]]+)\]\s+(?P<message>.*)$"
)
# Kubernetes event:  2026-11-24T09:12:40Z Warning BackOff pod/checkout-7d9f8b6c5-x2kqp message
_KUBERNETES_EVENT = re.compile(
    rf"^(?P<time>{_ISO_TIME})\s+(?P<level>Normal|Warning)\s+(?P<reason>\w+)\s+"
    r"(?P<object>[a-z]+/[\w.-]+)\s+(?P<message>.*)$"
)
# kubelet (klog):  2026-11-24T09:12:44Z kubelet[2231]: E1124 09:12:44.512 2231 file.go:12] message
_KLOG = re.compile(
    rf"^(?P<time>{_ISO_TIME})\s+(?P<service>[a-z][\w-]*)\[\d+\]:\s+(?P<level>[IWEF])\d{{4}}\s+"
    r"[\d:.]+\s+\d+\s+[\w./-]+:\d+\]\s+(?P<message>.*)$"
)
# nginx access log:  10.0.0.1 - - [24/Nov/2026:09:13:02 +0000] "GET /api/cart HTTP/1.1" 502 157
# The request is matched in parts that cannot overlap (path, optional query,
# optional protocol), so a crafted line cannot make the pattern slow.
_NGINX_ACCESS = re.compile(
    r'^\S+ - \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>[^\s"?]+)'
    r'(?:\?[^\s"]*)?(?: [^"]*)?" (?P<status>\d{3}) '
)
# nginx error log:  2026/11/24 09:13:02 [error] 31#31: *48213 connect() failed ...
_NGINX_ERROR = re.compile(
    r"^(?P<time>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(?P<level>[a-z]+)\] \d+#\d+: "
    r"(?:\*\d+ )?(?P<message>.*)$"
)

# Lines that belong to the entry above them (Java stack traces).
_CONTINUATION = re.compile(r"^(?:\s+\S|Caused by: |\.\.\. \d+ more)")
_CAUSED_BY = re.compile(r"^\s*(?P<cause>Caused by: .+)$")

# Words that suggest a level in a line that matches no known format.
_FATAL_HINT = re.compile(r"\b(?:FATAL|PANIC|CRITICAL)\b")
_ERROR_HINT = re.compile(r"\b(?:ERROR|Exception|Traceback)\b")
_WARN_HINT = re.compile(r"\bWARN(?:ING)?\b")

# --------------------------------------------------------------------------
# Signature building: replace the variable parts of a message by placeholders.
# The order matters (for example IP addresses before plain numbers).
# --------------------------------------------------------------------------
_HEX = "[0-9a-fA-F]"
_SIGNATURE_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    # UUIDs such as 7f3c1e20-8a1b-11ef-9c5d-0242ac120002
    (re.compile(rf"\b{_HEX}{{8}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{12}}\b"), "<ID>"),
    # IPv4 addresses, with an optional port
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"), "<IP>"),
    # Generated pod name endings such as -7d9f8b6c5-x2kqp
    (re.compile(r"-[a-z0-9]{8,10}-[a-z0-9]{5}(?![a-z0-9])"), "-<POD>"),
    # Long hexadecimal IDs (need a letter and a digit, so words and plain numbers are kept)
    (re.compile(r"\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d)[0-9a-f]{8,}\b"), "<HEX>"),
    # Long mixed tokens with letters and digits, such as record IDs (001Qy00000Xk3mPIAR)
    (re.compile(r"\b(?=[0-9A-Za-z]*\d)(?=[0-9A-Za-z]*[A-Za-z])[0-9A-Za-z]{12,}\b"), "<ID>"),
    # Durations written without a space: 40s, 1m20s, 30000ms
    (re.compile(r"\b(?:\d+(?:\.\d+)?(?:ms|s|m|h))+\b"), "<DURATION>"),
    # Any remaining number, including decimals (30000, 0.92, 1,024). A number glued
    # to the end of a word (sha1, group14) is part of a name and is kept.
    (re.compile(r"(?<![A-Za-z0-9])\d+(?:[.,]\d+)*"), "<N>"),
)
_POD_NAME_ENDING = re.compile(r"-[a-z0-9]{8,10}-[a-z0-9]{5}$")


@dataclass
class _Entry:
    """One parsed log line."""

    index: int  # position in the file, used to keep a stable order
    time: str | None
    level: str
    service: str
    message: str
    raw: str
    cause: str | None = None  # first "Caused by:" line of the stack trace below it


@dataclass
class _Group:
    """Entries that share a signature."""

    signature: str
    level: str
    service: str
    first_index: int
    count: int = 0
    first_seen: str | None = None
    last_seen: str | None = None
    samples: list[str] = field(default_factory=list)  # a few distinct raw lines
    cause: str | None = None  # the first "Caused by:" line seen in this group

    def evidence(self) -> list[str]:
        """Return the lines shown as evidence: the raw samples, then the root cause."""
        return self.samples + ([self.cause] if self.cause else [])


# --------------------------------------------------------------------------
# One small function per format. It receives the regex match and returns
# (level word, service, message). The timestamp is always the "time" group.
# --------------------------------------------------------------------------
_Builder = Callable[[re.Match[str]], tuple[str, str, str]]


def _from_mule(match: re.Match[str]) -> tuple[str, str, str]:
    application = _MULE_APPLICATION.search(match["thread"])
    service = application.group(1) if application else "mule-runtime"
    logger_name = match["logger"].rsplit(".", 1)[-1]
    return match["level"], service, f"{logger_name}: {match['message']}"


def _from_generic(match: re.Match[str]) -> tuple[str, str, str]:
    return match["level"], match["service"].strip(), match["message"]


def _from_kubernetes_event(match: re.Match[str]) -> tuple[str, str, str]:
    service = _POD_NAME_ENDING.sub("", match["object"])
    return match["level"], service, f"{match['reason']}: {match['message']}"


def _from_klog(match: re.Match[str]) -> tuple[str, str, str]:
    return match["level"], match["service"], match["message"]


def _status_level(status: str) -> str:
    """Map an HTTP status code to a level: 5xx is an error, 4xx a warning."""
    if status.startswith("5"):
        return "ERROR"
    if status.startswith("4"):
        return "WARN"
    return "INFO"


def _status_phrase(status: str) -> str:
    """Return the standard words for an HTTP status, for example "Bad Gateway" for 502."""
    try:
        return HTTPStatus(int(status)).phrase
    except ValueError:
        return "unknown status"


def _from_nginx_access(match: re.Match[str]) -> tuple[str, str, str]:
    status = match["status"]
    # The phrase keeps 502 and 503 in separate groups after numbers are replaced.
    phrase = _status_phrase(status)
    message = f"{match['method']} {match['path']} returned HTTP {status} ({phrase})"
    return _status_level(status), "nginx", message


def _from_nginx_error(match: re.Match[str]) -> tuple[str, str, str]:
    return match["level"], "nginx", match["message"]


# The formats, tried in this order. The first one that matches wins.
_FORMATS: tuple[tuple[re.Pattern[str], _Builder], ...] = (
    (_MULE, _from_mule),
    (_GENERIC_ISO, _from_generic),
    (_GENERIC_DATE_TIME, _from_generic),
    (_KUBERNETES_EVENT, _from_kubernetes_event),
    (_KLOG, _from_klog),
    (_NGINX_ACCESS, _from_nginx_access),
    (_NGINX_ERROR, _from_nginx_error),
)


def normalise_level(word: str) -> str | None:
    """Return one of DEBUG, INFO, WARN, ERROR, FATAL, or None for an unknown word."""
    return _LEVEL_NAMES.get(word.upper())


def _parse_known_format(index: int, line: str) -> _Entry | None:
    """Parse a line that matches one of the known formats, else return None."""
    for pattern, build in _FORMATS:
        match = pattern.match(line)
        if match is None:
            continue
        level_word, service, message = build(match)
        level = normalise_level(level_word)
        if level is None:
            continue  # looked like the format, but the "level" was some other word
        return _Entry(index, match["time"], level, service, message.strip(), line)
    return None


def _guess_entry(index: int, line: str) -> _Entry:
    """Build an entry for a line in an unknown format, guessing the level from keywords."""
    if _FATAL_HINT.search(line):
        level = "FATAL"
    elif _ERROR_HINT.search(line):
        level = "ERROR"
    elif _WARN_HINT.search(line):
        level = "WARN"
    else:
        level = "UNKNOWN"
    return _Entry(index, None, level, "unknown", line.strip(), line)


def build_signature(level: str, service: str, message: str) -> str:
    """Return the grouping key for a message: variable parts become placeholders."""
    text = message
    for pattern, placeholder in _SIGNATURE_RULES:
        text = pattern.sub(placeholder, text)
    text = " ".join(text.split())
    return f"{level} {service} {text}"[:MAX_SIGNATURE_LENGTH]


def _parse_lines(lines: list[str]) -> tuple[list[_Entry], int]:
    """Parse all lines. Returns the entries and how many lines matched a known format."""
    entries: list[_Entry] = []
    parsed = 0
    for index, line in enumerate(lines):
        if _CONTINUATION.match(line):
            # Part of a stack trace: remember the first root cause, skip the rest.
            cause = _CAUSED_BY.match(line)
            if cause and entries and entries[-1].cause is None:
                entries[-1].cause = cause["cause"].strip()
            continue
        entry = _parse_known_format(index, line)
        if entry is not None:
            parsed += 1
        else:
            entry = _guess_entry(index, line)
        entries.append(entry)
    return entries, parsed


def _add_evidence(group: _Group, entry: _Entry) -> None:
    """Keep a few distinct raw lines (and one root-cause line) as evidence."""
    sample = entry.raw.strip()[:MAX_SAMPLE_LENGTH]
    if len(group.samples) < MAX_SAMPLE_LINES and sample not in group.samples:
        group.samples.append(sample)
    if entry.cause and group.cause is None:
        group.cause = entry.cause[:MAX_SAMPLE_LENGTH]


def _group_entries(entries: list[_Entry]) -> list[_Group]:
    """Group the problem entries by signature and order the groups by importance."""
    groups: dict[str, _Group] = {}
    for entry in entries:
        if entry.level not in PROBLEM_LEVELS:
            continue
        # The root cause is part of the signature, so the same message with a
        # different cause is a different group.
        message = f"{entry.message} | {entry.cause}" if entry.cause else entry.message
        signature = build_signature(entry.level, entry.service, message)
        group = groups.get(signature)
        if group is None:
            group = _Group(signature, entry.level, entry.service, first_index=entry.index)
            groups[signature] = group
        group.count += 1
        if entry.time:
            group.first_seen = group.first_seen or entry.time
            group.last_seen = entry.time
        _add_evidence(group, entry)
    # Most serious level first, then the most frequent, then the earliest.
    return sorted(
        groups.values(),
        key=lambda group: (PROBLEM_LEVELS.index(group.level), -group.count, group.first_index),
    )


def _apply_caps(groups: list[_Group]) -> list[_Group]:
    """Keep the most important groups that fit the count and size limits."""
    kept: list[_Group] = []
    used = 0
    for group in groups[:MAX_GROUPS]:
        size = len(group.signature) + sum(len(line) for line in group.evidence())
        if kept and used + size > MAX_PROMPT_CHARS:
            break
        kept.append(group)
        used += size
    return kept


def preprocess_log(text: str) -> PreprocessResult:
    """Parse a log, group its errors and warnings, and cap the result.

    Args:
        text: the complete log file as text (untrusted input).

    Returns:
        Counts per level and the groups of repeated problems, ordered by
        importance and named G1, G2, and so on.
    """
    all_lines = [line.rstrip()[:MAX_LINE_LENGTH] for line in text.splitlines() if line.strip()]
    lines = all_lines[:MAX_LINES]
    notes: list[str] = []
    if len(all_lines) > MAX_LINES:
        notes.append(
            f"The file has {len(all_lines):,} lines. Only the first {MAX_LINES:,} were analysed."
        )

    entries, parsed_lines = _parse_lines(lines)
    groups = _group_entries(entries)
    kept = _apply_caps(groups)
    if len(kept) < len(groups):
        notes.append(
            f"Found {len(groups)} groups of errors and warnings. "
            f"The {len(kept)} most important were analysed."
        )

    level_counts = Counter(entry.level for entry in entries)
    return PreprocessResult(
        total_lines=len(lines),
        parsed_lines=parsed_lines,
        level_counts=dict(level_counts),
        groups=[
            ErrorGroup(
                group_id=f"G{number}",
                signature=group.signature,
                level=group.level,
                service=group.service,
                count=group.count,
                first_seen=group.first_seen,
                last_seen=group.last_seen,
                sample_lines=group.evidence(),
            )
            for number, group in enumerate(kept, start=1)
        ],
        total_groups=len(groups),
        truncated=bool(notes),
        notes=notes,
    )
