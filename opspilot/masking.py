"""Replace sensitive values in log text with placeholders. No LLM is used.

A log file can contain values that should not leave the app: email addresses,
IP addresses, payment card numbers, passwords, API keys and tokens. This
module replaces each of them with a placeholder. The pre-processor calls it on
the complete log text as its very first step, so everything after it (the
error groups, the prompts for the LLM, the Slack message, the JIRA tickets,
the database and the web page) only ever sees the masked text.

There are two kinds of placeholders:

* ``[EMAIL-1]`` and ``[IP-2]`` carry a number. The same address gets the same
  number everywhere in one log, so the LLM can still tell that one address
  keeps failing, without learning the address itself.
* ``[CARD]`` and ``[SECRET]`` carry no number, because nothing useful could be
  learned from one.

Limits. The values are found by their shape, with regular expressions. That
works for an email address or for ``password=...``, but not for a person's
name or for a secret in the middle of a sentence. Masking lowers the risk; it
is not a promise that nothing sensitive is left. When in doubt the patterns
hide too much rather than too little: the word after ``token:`` is masked even
when it is only ``expired``.

The log text is untrusted input. The patterns use bounded repeats ({1,64}
instead of +) wherever a crafted line could otherwise make them slow.
"""

import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass

from opspilot.wording import plural

# The kinds of values that are masked, as they are named in counts and on the page.
EMAILS = "email addresses"
IP_ADDRESSES = "IP addresses"
CARD_NUMBERS = "card numbers"
CREDENTIALS = "passwords, keys and tokens"
_ALL_KINDS: tuple[str, ...] = (EMAILS, IP_ADDRESSES, CARD_NUMBERS, CREDENTIALS)

MASKED_CARD = "[CARD]"
MASKED_CREDENTIAL = "[SECRET]"

# One sentence for the page, shown where a log is uploaded.
MASKING_NOTICE = (
    "Privacy: email addresses, IP addresses, card numbers, passwords, keys and tokens "
    "are replaced by placeholders before the log is analysed."
)
NOTHING_TO_MASK = "No sensitive values were found in this log, so nothing had to be masked."

# --------------------------------------------------------------------------
# The patterns, in the order in which they are applied.
# --------------------------------------------------------------------------

# A private key. It spans several lines, from a "BEGIN ... PRIVATE KEY" line to
# the matching "END" line. The part in between contains no hyphen, so the
# pattern stops at the next hyphen and cannot run far.
_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----[^-]{0,10000}-----END [A-Z ]{0,30}PRIVATE KEY-----"
)

# User name and password inside an address:  postgres://app:example@db.example:5432/orders
_ADDRESS_LOGIN = re.compile(r"(?<=://)[^\s/@:]{1,100}:[^\s/@]{1,200}(?=@)")

# A field that holds a credential. The field name must END with one of these
# words, so "password=", "db_password:" and "api_key=" are found, while
# "token_ttl=3600" and "secretName: tls-cert" are left alone.
_CREDENTIAL_NAME = (
    r"(?:passw(?:or)?d|passphrase|pwd|secret|token|credentials?|authorization"
    r"|(?:api|access|secret|private|auth)[_-]?key)"
)
# After the name: an optional quote, ":" or "=", and an optional "Bearer" or
# "Basic". Spaces are allowed around the sign, but never a line break.
_FIELD_SIGN = r"""["']?[ \t]{0,3}[:=][ \t]{0,3}(?:(?:bearer|basic)[ \t]{1,3})?"""
# The value: text in double quotes, text in single quotes, or one word.
_FIELD_VALUE = r""""(?:[^"\\\n]|\\.){0,2000}"|'(?:[^'\\\n]|\\.){0,2000}'|["']?[^\s"',;&]{1,2000}"""
_CREDENTIAL_FIELD = re.compile(
    rf"(?i)(?P<name>{_CREDENTIAL_NAME}{_FIELD_SIGN})(?P<value>{_FIELD_VALUE})"
)

# The word "Bearer" followed by a long token, without a field name in front.
_BEARER_TOKEN = re.compile(r"(?i)(?P<name>\bbearer[ \t]{1,3})(?P<value>[A-Za-z0-9._~+/=-]{16,})")

# Credentials that can be recognised by their own shape.
_KNOWN_CREDENTIAL_SHAPES = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"  # JSON Web Token
    r"|\bsk-[A-Za-z0-9_-]{20,}"  # API keys of several AI providers
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}"  # GitHub tokens
    r"|\bAKIA[0-9A-Z]{16}\b"  # AWS access key IDs
    r"|\bxox[abprs]-[A-Za-z0-9-]{10,}"  # Slack tokens
)

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}")

# A payment card number: 13 to 19 digits in one run, or in groups of four
# separated by spaces or hyphens. A match is only masked when it also passes
# the checks in _is_card_number.
_CARD_NUMBER = re.compile(
    r"(?<![\w.-])(?:\d{13,19}|\d{4}(?:[ -]\d{4}){2}[ -]\d{1,7})(?![\w-]|\.\d)"
)
_TWO_DIGITS = 10

# IPv4 address: four numbers with dots, such as 10.42.5.21. A fifth number
# before or after it means that it is something else, such as a version.
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\w)")
_HIGHEST_IPV4_PART = 255

# IPv6 address: eight groups of hexadecimal digits with colons, or fewer groups
# with "::" for the left-out ones, such as fe80::1. A clock time such as
# 09:12:44 has neither eight groups nor "::", so it is not matched.
_GROUP = "[0-9A-Fa-f]{1,4}"
_GROUPS = rf"{_GROUP}(?::{_GROUP}){{0,6}}"  # one to seven groups
_IPV6 = re.compile(
    rf"(?<![\w:])(?:(?:{_GROUP}:){{7}}{_GROUP}|(?:{_GROUPS})?::(?:{_GROUPS})?)(?![\w:])"
)


def _is_card_number(text: str) -> bool:
    """Return True when a run of digits is very likely a payment card number.

    Two checks keep order numbers and timestamps from being masked by mistake:

    1. The start. The numbers of the big card networks start with 3, 4, 5 or
       6, or with 22 to 27. A date and time written as 20261124021407 starts
       with 20, so it is never taken for a card.
    2. The Luhn check, the checksum that is built into every card number.
       Going from the right, every second digit is doubled. A result with two
       digits is replaced by the sum of its digits (16 becomes 1 + 6 = 7, which
       is the same as 16 - 9). The sum of all digits must then end in 0.
    """
    digits = "".join(character for character in text if character.isdigit())
    starts_like_a_card = digits[0] in "3456" or "22" <= digits[:2] <= "27"
    if not starts_like_a_card:
        return False
    total = 0
    for position, character in enumerate(reversed(digits)):
        digit = int(character)
        if position % 2 == 0:
            total += digit
            continue
        doubled = digit * 2
        total += doubled - 9 if doubled >= _TWO_DIGITS else doubled
    return total % 10 == 0


@dataclass
class MaskedText:
    """A text after masking, and how many values of each kind were replaced."""

    text: str
    counts: dict[str, int]


class _Masker:
    """Replaces the values in one text and keeps count.

    One object is used for one log. It remembers which address got which
    number, and that list is gone as soon as the object is no longer used.
    Each method below is called by ``re.sub`` once for every match of a
    pattern, and returns the text that takes the place of the match.
    """

    def __init__(self) -> None:
        self.counts: Counter[str] = Counter()
        # For each numbered kind: the addresses seen so far and their numbers.
        self._numbers: dict[str, dict[str, int]] = {EMAILS: {}, IP_ADDRESSES: {}}

    def _numbered(self, kind: str, label: str, value: str) -> str:
        """Return the placeholder of an address: the same address, the same number."""
        known = self._numbers[kind]
        key = value.lower()  # USER@EXAMPLE.COM and user@example.com are one address
        if key not in known:
            known[key] = len(known) + 1
        self.counts[kind] += 1
        return f"[{label}-{known[key]}]"

    def email(self, match: re.Match[str]) -> str:
        return self._numbered(EMAILS, "EMAIL", match[0])

    def ipv4(self, match: re.Match[str]) -> str:
        if any(int(part) > _HIGHEST_IPV4_PART for part in match[0].split(".")):
            return match[0]  # 300.1.2.3 is not an address
        return self._numbered(IP_ADDRESSES, "IP", match[0])

    def ipv6(self, match: re.Match[str]) -> str:
        if match[0] == "::":
            return match[0]  # two colons alone are not an address worth hiding
        return self._numbered(IP_ADDRESSES, "IP", match[0])

    def card(self, match: re.Match[str]) -> str:
        if not _is_card_number(match[0]):
            return match[0]
        self.counts[CARD_NUMBERS] += 1
        return MASKED_CARD

    def credential(self, match: re.Match[str]) -> str:
        """Replace the whole match."""
        self.counts[CREDENTIALS] += 1
        return MASKED_CREDENTIAL

    def credential_value(self, match: re.Match[str]) -> str:
        """Replace the value of a field and keep its name, so the line still reads well."""
        value = match["value"]
        if value.strip("\"'") == MASKED_CREDENTIAL:
            return match[0]  # masked already, for example by an earlier pattern
        # Quotes around the value are kept:  "password": "[SECRET]"
        opening = value[0] if value[0] in "\"'" else ""
        closing = opening if len(value) > 1 and value.endswith(opening) else ""
        self.counts[CREDENTIALS] += 1
        return f"{match['name']}{opening}{MASKED_CREDENTIAL}{closing}"

    def mask(self, text: str) -> str:
        """Apply every pattern to the text, one after the other."""
        # The order matters. Credentials come first: a password inside an address
        # ("user:password@host.example") would otherwise be taken for an email address.
        rules = (
            (_PRIVATE_KEY_BLOCK, self.credential),
            (_ADDRESS_LOGIN, self.credential),
            (_CREDENTIAL_FIELD, self.credential_value),
            (_BEARER_TOKEN, self.credential_value),
            (_KNOWN_CREDENTIAL_SHAPES, self.credential),
            (_EMAIL, self.email),
            (_CARD_NUMBER, self.card),
            (_IPV4, self.ipv4),
            (_IPV6, self.ipv6),
        )
        for pattern, replace in rules:
            text = pattern.sub(replace, text)
        return text


def mask_sensitive_values(text: str) -> MaskedText:
    """Replace the sensitive values in a log text with placeholders.

    Args:
        text: the complete log file as text (untrusted input).

    Returns:
        The masked text and the number of replaced values per kind.
    """
    masker = _Masker()
    masked_text = masker.mask(text)
    counts = {kind: masker.counts[kind] for kind in _ALL_KINDS if masker.counts[kind]}
    return MaskedText(text=masked_text, counts=counts)


def describe_masking(counts: Mapping[str, int]) -> str:
    """Return one sentence on what was masked, for the page and the command line."""
    total = sum(counts.values())
    if total == 0:
        return NOTHING_TO_MASK
    details = "; ".join(f"{kind}: {count:,}" for kind, count in counts.items())
    return f"{plural(total, 'sensitive value')} masked before the AI saw this log ({details})."
