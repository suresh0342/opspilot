"""Small helpers for the words shown to people."""


def plural(count: int, noun: str) -> str:
    """Return a count with its noun: ``1 issue``, ``3 issues``, ``1,234 lines``."""
    return f"{count:,} {noun}" if count == 1 else f"{count:,} {noun}s"
