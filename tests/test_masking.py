"""Tests for the masking step: sensitive values are replaced by placeholders."""

import time

import pytest

from opspilot.masking import (
    CARD_NUMBERS,
    CREDENTIALS,
    EMAILS,
    IP_ADDRESSES,
    NOTHING_TO_MASK,
    describe_masking,
    mask_sensitive_values,
)

# Made-up values. They are put together from pieces, so that no line of this
# file looks like a real key to the secret scan (scripts/secret_scan.py).
FAKE_API_KEY = "sk-" + "ab12" * 8
FAKE_GITHUB_TOKEN = "ghp_" + "Ab12" * 9
FAKE_AWS_KEY_ID = "AKIA" + "A1B2" * 4
FAKE_SLACK_TOKEN = "xoxb-" + "1234-abcd-" * 2 + "wxyz"
FAKE_WEB_TOKEN = ".".join(["eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0In0", "c2ln" * 4])
FAKE_PRIVATE_KEY = "\n".join(
    [
        "-----BEGIN " + "PRIVATE KEY-----",
        "MIIEvQIBADANBgkq",
        "hkiG9w0BAQEFAASC",
        "-----END " + "PRIVATE KEY-----",
    ]
)
TEST_CARD = "4111 1111 1111 1111"  # the well-known test number of a card network, not a real card


def masked(text: str) -> str:
    return mask_sensitive_values(text).text


def assert_untouched(text: str) -> None:
    result = mask_sensitive_values(text)
    assert (result.text, result.counts) == (text, {})


# --- email addresses ------------------------------------------------------------


def test_an_email_address_becomes_a_numbered_placeholder():
    result = mask_sensitive_values("login failed for jane.doe@example.com after 3 tries")

    assert result.text == "login failed for [EMAIL-1] after 3 tries"
    assert result.counts == {EMAILS: 1}


def test_the_same_address_gets_the_same_number_everywhere():
    text = (
        "from a@example.com to b@example.org, bounced back to A@Example.com and 10.0.0.7, 10.0.0.7"
    )

    result = mask_sensitive_values(text)

    assert (
        result.text == "from [EMAIL-1] to [EMAIL-2], bounced back to [EMAIL-1] and [IP-1], [IP-1]"
    )
    assert result.counts == {EMAILS: 3, IP_ADDRESSES: 2}


@pytest.mark.parametrize(
    "text",
    [
        "thread [orders-api].flow.BLOCKING @5c2e1a9f",  # a Mule thread name
        "object com.example.Order@5c2e1a9f",  # a Java object reference
        "image registry/app@sha256:9f2c",  # a container image digest
        "ssh root@build-server-1 failed",  # no domain ending, so not an email address
    ],
)
def test_an_at_sign_alone_does_not_make_an_email_address(text):
    assert_untouched(text)


# --- IP addresses -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("upstream 10.42.5.21:8080 refused", "upstream [IP-1]:8080 refused"),
        ("retrying 192.168.1.20.", "retrying [IP-1]."),  # the dot ends the sentence
        ("allow 10.0.0.0/8 only", "allow [IP-1]/8 only"),
        ("listening on [::1]:8080", "listening on [[IP-1]]:8080"),
        ("peer fe80::1ff:fe23:4567:890a%eth0 is down", "peer [IP-1]%eth0 is down"),
        ("from 2001:0db8:85a3:0000:0000:8a2e:0370:7334 today", "from [IP-1] today"),
    ],
)
def test_ip_addresses_of_both_kinds_are_masked(text, expected):
    result = mask_sensitive_values(text)

    assert result.text == expected
    assert result.counts == {IP_ADDRESSES: 1}


@pytest.mark.parametrize(
    "text",
    [
        "nginx 1.25.3 started",  # a version with three parts
        "build 1.2.3.4.5 deployed",  # five parts
        "agent v10.2.3.4 connected",  # a version that starts with a letter
        "browser Chrome/120.0.6099.109",  # one part is too long for an address
        "ratio 300.1.2.3 is odd",  # 300 is too large for an address
        "started at 09:12:44 on node-1",  # a clock time
        "device aa:bb:cc:dd:ee:ff joined",  # a hardware address
        "call to std::vector failed",  # two colons in code
    ],
)
def test_numbers_that_only_look_like_an_address_are_kept(text):
    assert_untouched(text)


# --- card numbers -----------------------------------------------------------------


@pytest.mark.parametrize(
    "card", [TEST_CARD, TEST_CARD.replace(" ", "-"), TEST_CARD.replace(" ", "")]
)
def test_a_card_number_is_masked_with_or_without_separators(card):
    result = mask_sensitive_values(f"charge declined for card {card}, order 7781")

    assert result.text == "charge declined for card [CARD], order 7781"
    assert result.counts == {CARD_NUMBERS: 1}


@pytest.mark.parametrize(
    "text",
    [
        "trace 4111111111111112 closed",  # sixteen digits, but the checksum is wrong
        "epoch 1732435200123 received",  # a timestamp in milliseconds: no card starts with 1
        "batch 20261124021407 of 2026-11-24 02:14:07,113",  # dates and times start with 20
        "id 2111111111111117 stored",  # passes the checksum, but no card starts with 21
        "sku 4111-1111-1111 shipped",  # too short
    ],
)
def test_long_numbers_that_are_not_cards_are_kept(text):
    assert_untouched(text)


# --- passwords, keys and tokens ---------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("db_password=made-up-value retrying", "db_password=[SECRET] retrying"),
        (
            '{"user": "app", "password": "made up, value"}',
            '{"user": "app", "password": "[SECRET]"}',
        ),
        ("config {'api_key': 'made-up'}", "config {'api_key': '[SECRET]'}"),
        ("GET /login?token=made-up&user=7 failed", "GET /login?token=[SECRET]&user=7 failed"),
        ("Authorization: Bearer made.up.value", "Authorization: Bearer [SECRET]"),
        ("X-Api-Key: 12345 rejected", "X-Api-Key: [SECRET] rejected"),
        ("AWS_SECRET_ACCESS_KEY=made/up+value", "AWS_SECRET_ACCESS_KEY=[SECRET]"),
        ("client_secret : made-up, scope=read", "client_secret : [SECRET], scope=read"),
        ('PASSWD="made-up', 'PASSWD="[SECRET]'),  # the closing quote is missing in the log
    ],
)
def test_the_value_of_a_credential_field_is_masked_and_its_name_is_kept(text, expected):
    result = mask_sensitive_values(text)

    assert result.text == expected
    assert result.counts == {CREDENTIALS: 1}


@pytest.mark.parametrize(
    "text",
    [
        "token issued client=web-portal ttl_s=3600",
        "token_ttl=3600 and max_tokens: 512",
        'secret "tls-cert" not found',
        "secretName: tls-cert",
        "password policy updated",
        "bearer authentication failed",
    ],
)
def test_ordinary_words_around_a_credential_word_are_kept(text):
    assert_untouched(text)


def test_a_field_without_a_value_does_not_swallow_the_next_line():
    assert_untouched("password:\n2026-11-24T08:00:01.123Z INFO [auth] next line")


def test_the_login_inside_an_address_is_masked_and_is_not_taken_for_an_email():
    text = "cannot connect to postgres://app_user:made-up@db.internal.example:5432/orders"

    result = mask_sensitive_values(text)

    assert result.text == "cannot connect to postgres://[SECRET]@db.internal.example:5432/orders"
    assert result.counts == {CREDENTIALS: 1}


def test_an_address_without_a_login_is_kept():
    assert_untouched("GET https://shop.example:8443/cart?page=2 returned 502")


@pytest.mark.parametrize(
    "credential",
    [FAKE_API_KEY, FAKE_GITHUB_TOKEN, FAKE_AWS_KEY_ID, FAKE_SLACK_TOKEN, FAKE_WEB_TOKEN],
)
def test_credentials_with_a_known_shape_are_masked_without_a_field_name(credential):
    result = mask_sensitive_values(f"request used {credential} and was rejected")

    assert result.text == "request used [SECRET] and was rejected"
    assert result.counts == {CREDENTIALS: 1}


def test_a_long_token_after_the_word_bearer_is_masked():
    assert masked("sent header Bearer " + "a1B2" * 6) == "sent header Bearer [SECRET]"


def test_a_private_key_over_several_lines_becomes_one_placeholder():
    result = mask_sensitive_values(f"loading key\n{FAKE_PRIVATE_KEY}\nkey loaded")

    assert result.text == "loading key\n[SECRET]\nkey loaded"
    assert result.counts == {CREDENTIALS: 1}


# --- the result as a whole ----------------------------------------------------------


ALL_KINDS_LINE = (
    f"user jane.doe@example.com from 203.0.113.9 paid with {TEST_CARD} "
    "using api_key=made-up and Authorization: Bearer made.up.value"
)


def test_counts_are_reported_per_kind_in_a_fixed_order():
    result = mask_sensitive_values(ALL_KINDS_LINE)

    assert result.text == (
        "user [EMAIL-1] from [IP-1] paid with [CARD] "
        "using api_key=[SECRET] and Authorization: Bearer [SECRET]"
    )
    assert list(result.counts.items()) == [
        (EMAILS, 1),
        (IP_ADDRESSES, 1),
        (CARD_NUMBERS, 1),
        (CREDENTIALS, 2),
    ]


def test_masking_a_masked_text_again_changes_nothing():
    once = mask_sensitive_values(ALL_KINDS_LINE + "\npostgres://app:made-up@db.example/orders")

    assert_untouched(once.text)


def test_numbers_start_again_for_every_log():
    assert masked("first log 10.0.0.1") == "first log [IP-1]"
    assert masked("second log 10.9.9.9") == "second log [IP-1]"


def test_the_sentence_for_the_page_names_every_kind():
    assert describe_masking({}) == NOTHING_TO_MASK
    assert describe_masking({IP_ADDRESSES: 1}) == (
        "1 sensitive value masked before the AI saw this log (IP addresses: 1)."
    )
    assert describe_masking({IP_ADDRESSES: 1200, CREDENTIALS: 2}) == (
        "1,202 sensitive values masked before the AI saw this log "
        "(IP addresses: 1,200; passwords, keys and tokens: 2)."
    )


@pytest.mark.parametrize(
    "piece",
    ["a", "1.", "ab:", "a@", 'password="', "eyJ", "4111 ", "-----BEGIN " + "PRIVATE KEY-----\n"],
)
def test_masking_stays_fast_on_text_crafted_to_be_slow(piece):
    text = piece * (500_000 // len(piece))

    started = time.perf_counter()
    mask_sensitive_values(text)

    assert time.perf_counter() - started < 2.0
