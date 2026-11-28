"""Tests for the small wording helpers."""

import pytest

from opspilot.wording import plural


@pytest.mark.parametrize(
    ("count", "expected"),
    [(0, "0 issues"), (1, "1 issue"), (2, "2 issues"), (1234, "1,234 issues")],
)
def test_plural_adds_an_s_for_every_count_but_one(count, expected):
    assert plural(count, "issue") == expected
