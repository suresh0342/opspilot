"""Tests for the command-line runner (``run_cli.py``) with a fake LLM."""

import logging

import pytest

import run_cli
from opspilot.graph import UNRECOGNISED_LOG, PipelineDeps
from tests.factories import make_settings
from tests.test_pipeline import LOG_WITH_PROBLEMS, scripted_llm


@pytest.fixture
def cli(monkeypatch, capsys):
    """Return a function that runs the command line and gives (exit code, output, errors)."""
    settings = make_settings()
    monkeypatch.setattr(run_cli, "load_settings", lambda: settings)
    monkeypatch.setattr(
        run_cli, "build_deps", lambda settings: PipelineDeps(settings=settings, llm=scripted_llm())
    )
    # The real command line logs warnings and errors only. The test does the same
    # without replacing the log handlers, and puts the level back afterwards.
    logger = logging.getLogger("opspilot")
    level_before = logger.level
    monkeypatch.setattr(
        run_cli, "configure_logging", lambda *args, **kwargs: logger.setLevel(logging.WARNING)
    )

    def run(*arguments: object) -> tuple[int, str, str]:
        exit_code = run_cli.main([str(argument) for argument in arguments])
        captured = capsys.readouterr()
        return exit_code, captured.out, captured.err

    yield run
    logger.setLevel(level_before)


@pytest.fixture
def log_file(tmp_path):
    path = tmp_path / "orders.log"
    path.write_text(LOG_WITH_PROBLEMS, encoding="utf-8")
    return path


def test_cli_analyses_a_log_and_prints_the_report(cli, log_file, tmp_path):
    runbook_file = tmp_path / "runbook.md"

    exit_code, output, errors = cli(log_file, "--runbook-out", runbook_file)

    assert (exit_code, errors) == (0, "")
    assert "analysing orders.log as guest (dry run)" in output
    # The trace: one line when a step starts and one when it ends.
    assert "[running] Log Classifier Agent: 2 error groups with sample lines" in output
    assert "Human approval gate: 1 approved, 0 rejected" in output
    assert output.count("[awaiting approval]") == 1
    # The report: issues with their fix, the runbook and the dry-run integrations.
    assert "ISSUE-1 [CRITICAL] Database connection pool exhausted" in output
    assert "1. Find the slow query" in output
    assert "# Runbook: orders-api incident" in output
    assert (
        "JIRA ticket for ISSUE-1 (dry run): [CRITICAL] Database connection pool exhausted" in output
    )
    assert "Slack (dry run): OpsPilot: 2 issues (1 critical, 1 low) in orders.log" in output
    assert "Privacy: No sensitive values were found in this log" in output
    assert runbook_file.read_text(encoding="utf-8").startswith("# Runbook: orders-api incident")


def test_reject_all_creates_no_ticket(cli, log_file):
    exit_code, output, _ = cli(log_file, "--reject-all")

    assert exit_code == 0
    assert "Human approval gate: 0 approved, 1 rejected" in output
    assert "JIRA: no tickets (no critical issue was approved)" in output


def test_a_log_in_an_unknown_format_ends_with_an_explanation_and_exit_code_1(cli, tmp_path):
    path = tmp_path / "notes.txt"
    path.write_text("backup started\ncopying 12 files\nall done\n", encoding="utf-8")

    exit_code, output, errors = cli(path)

    assert exit_code == 1
    assert UNRECOGNISED_LOG in errors
    assert "ISSUES (0)" in output
    assert "Slack" not in output  # no all-clear message was prepared


@pytest.mark.parametrize(
    ("file_name", "content", "expected"),
    [
        ("missing.log", None, "Could not read the file"),
        ("picture.png", b"\x89PNG", "Only .log or .txt files can be analysed"),
        ("empty.log", b"", "This file is empty"),
        ("binary.log", b"abc\x00def", "contains binary data"),
    ],
)
def test_a_file_that_cannot_be_used_is_refused_politely(
    cli, tmp_path, file_name, content, expected
):
    path = tmp_path / file_name
    if content is not None:
        path.write_bytes(content)

    exit_code, output, errors = cli(path)

    assert exit_code == 1
    assert output == ""
    assert expected in errors


def test_without_an_llm_the_run_stops_with_a_friendly_message(cli, log_file, monkeypatch):
    monkeypatch.setattr(
        run_cli, "build_deps", lambda settings: PipelineDeps(settings=settings, llm=None)
    )

    exit_code, _, errors = cli(log_file)

    assert exit_code == 1
    assert "Live analysis is not configured" in errors


def test_real_dependencies_use_a_live_client_only_when_one_is_configured():
    assert run_cli.build_deps(make_settings(OPENROUTER_API_KEY=None)).llm is None
    assert run_cli.build_deps(make_settings()).llm is not None
