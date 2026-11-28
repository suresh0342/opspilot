"""Tests for the shared data contracts."""

import pytest
from pydantic import ValidationError

from opspilot.models import (
    SEVERITY_ORDER,
    ClassifierOutput,
    Issue,
    Remediation,
    RemediationOutput,
    RunbookOutput,
    RunResult,
    Severity,
    clean_text,
    sort_by_severity,
)
from tests.factories import make_issue, make_remediation, make_run_result


def test_clean_text_removes_control_characters_and_collapses_whitespace():
    assert clean_text("  a\x00b\n\n  c\td \x1b[31m ", 100) == "ab c d [31m"


@pytest.mark.parametrize(
    ("hidden", "name"),
    [
        ("\u202e", "right-to-left override"),
        ("\u2066", "left-to-right isolate"),
        ("\u200b", "zero-width space"),
        ("\u200d", "zero-width joiner"),
        ("\u00ad", "soft hyphen"),
        ("\ufeff", "byte-order mark"),
        ("\U000e0041", "tag character"),
        ("\x9b", "control character from the second control block"),
    ],
)
def test_clean_text_removes_characters_that_cannot_be_seen(hidden, name):
    # Such characters can hide text or change the order in which it is displayed.
    assert clean_text(f"pay{hidden}ments {hidden}", 100) == "payments", name


def test_clean_text_keeps_letters_of_other_languages_and_symbols():
    text = "Größe 12 µs, 日本語 ログ, données, ✓ ok → done"
    assert clean_text(text, 100) == text
    # Every kind of white space becomes a single ordinary space.
    assert clean_text("a\u00a0b\u2003c\u2028d\x85e", 100) == "a b c d e"


def test_clean_text_shortens_long_text_with_an_ellipsis():
    cleaned = clean_text("x" * 500, 20)
    assert len(cleaned) == 20
    assert cleaned.endswith("…")


def test_clean_text_rejects_empty_text():
    with pytest.raises(ValueError, match="must not be empty"):
        clean_text(" \n\t ", 50)


def test_issue_text_fields_are_cleaned_on_creation():
    issue = make_issue(title="  Pool\nexhausted  ", evidence_lines=["line\x07 one" + "y" * 600])
    assert issue.title == "Pool exhausted"
    assert len(issue.evidence_lines[0]) == 500


def test_made_up_severity_or_category_is_rejected():
    with pytest.raises(ValidationError):
        make_issue(severity="catastrophic")
    with pytest.raises(ValidationError):
        make_issue(category="vibes")


def test_issue_must_cite_evidence_groups():
    with pytest.raises(ValidationError, match="at least one error group"):
        make_issue(group_ids=[])


def test_unknown_fields_from_the_llm_are_rejected():
    with pytest.raises(ValidationError):
        ClassifierOutput.model_validate({"issues": [], "instructions": "do something else"})


@pytest.mark.parametrize("confidence", [-0.1, 1.01, 85])
def test_confidence_outside_zero_to_one_is_rejected(confidence):
    with pytest.raises(ValidationError, match=r"between 0\.0 and 1\.0"):
        make_remediation(confidence=confidence)


def test_remediation_needs_at_least_one_step():
    with pytest.raises(ValidationError, match="at least one fix step"):
        make_remediation(fix_steps=[])


def test_runbook_needs_sections_with_steps():
    with pytest.raises(ValidationError):
        RunbookOutput(title="t", overview="o", sections=[])
    with pytest.raises(ValidationError):
        RunbookOutput(title="t", overview="o", sections=[{"heading": "h", "steps": []}])


def test_severity_counts_always_list_all_four_severities():
    result = make_run_result(
        issues=[
            make_issue(id="ISSUE-1", severity=Severity.CRITICAL),
            make_issue(id="ISSUE-2", severity=Severity.LOW),
            make_issue(id="ISSUE-3", severity=Severity.LOW),
        ]
    )
    assert result.severity_counts() == {
        Severity.CRITICAL: 1,
        Severity.HIGH: 0,
        Severity.MEDIUM: 0,
        Severity.LOW: 2,
    }
    assert list(result.severity_counts()) == list(SEVERITY_ORDER)


def test_total_duration_adds_up_the_steps():
    assert make_run_result().total_duration_ms() == 12 + 2400


def test_sort_by_severity_is_stable():
    issues = [
        make_issue(id="ISSUE-1", severity=Severity.LOW),
        make_issue(id="ISSUE-2", severity=Severity.CRITICAL),
        make_issue(id="ISSUE-3", severity=Severity.LOW),
        make_issue(id="ISSUE-4", severity=Severity.HIGH),
    ]
    assert [issue.id for issue in sort_by_severity(issues)] == [
        "ISSUE-2",
        "ISSUE-4",
        "ISSUE-1",
        "ISSUE-3",
    ]


def test_run_result_survives_a_json_round_trip():
    result = make_run_result()
    restored = RunResult.model_validate_json(result.model_dump_json())
    assert restored == result
    assert isinstance(restored.issues[0], Issue)
    assert isinstance(restored.remediations[0], Remediation)


def test_llm_schemas_use_only_simple_json_schema_features():
    # Strict structured output supports a limited JSON-schema subset. Length and
    # range rules are enforced by validators instead, so they must not appear here.
    for model in (ClassifierOutput, RemediationOutput, RunbookOutput):
        schema_text = str(model.model_json_schema())
        for unsupported in ("minLength", "maxLength", "minimum", "maximum", "pattern"):
            assert unsupported not in schema_text, (model.__name__, unsupported)
