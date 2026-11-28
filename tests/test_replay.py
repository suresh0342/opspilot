"""Tests for saved runs ("Replay saved run")."""

import re

import pytest

from opspilot import replay
from opspilot.models import AgentStatus, Severity
from opspilot.preprocessor import preprocess_log
from opspilot.replay import load_saved_run, save_run, saved_run_path
from opspilot.samples import SAMPLES, Sample, get_sample, load_sample_text
from opspilot.state import PIPELINE_STEPS
from tests.factories import make_run_result

SAMPLE = Sample(key="unit_test", title="t", description="d", filename="unit_test.log")


@pytest.fixture
def saved_runs_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(replay, "SAVED_RUNS_DIR", tmp_path / "saved_runs")
    return tmp_path / "saved_runs"


def test_a_run_can_be_saved_and_loaded_again(saved_runs_dir):
    result = make_run_result()
    path = save_run(SAMPLE, result)
    assert path == saved_runs_dir / "unit_test.json"
    assert load_saved_run(SAMPLE) == result


def test_missing_saved_run_is_none(saved_runs_dir):
    assert load_saved_run(SAMPLE) is None


@pytest.mark.parametrize("content", ["", "not json", "{}", '{"run_id": 5}', '["a list"]'])
def test_damaged_saved_run_is_none_instead_of_an_error(saved_runs_dir, content):
    saved_runs_dir.mkdir()
    saved_run_path(SAMPLE).write_text(content)
    assert load_saved_run(SAMPLE) is None


def test_sample_catalogue_is_complete_and_readable():
    assert [sample.key for sample in SAMPLES] == [
        "integration_platform",
        "kubernetes_nginx",
        "healthy_with_warnings",
    ]
    for sample in SAMPLES:
        assert get_sample(sample.key) is sample
        assert len(load_sample_text(sample).splitlines()) > 100
    with pytest.raises(KeyError):
        get_sample("no-such-sample")


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda sample: sample.key)
def test_committed_saved_run_is_complete_and_a_pure_dry_run(sample):
    result = load_saved_run(sample)
    assert result is not None, "run scripts/generate_saved_runs.py"
    assert result.error is None
    assert result.source_name == sample.filename
    assert result.source_kind == "sample"
    assert result.issues
    assert len(result.remediations) == len(result.issues)
    assert result.runbook is not None
    assert "- [ ]" in result.runbook.markdown
    # One trace row per pipeline step, in order, each finished or deliberately skipped.
    assert [row.agent for row in result.trace] == [step.key for step in PIPELINE_STEPS]
    assert {row.status for row in result.trace} <= {AgentStatus.DONE, AgentStatus.SKIPPED}
    # Nothing in a recording was really sent, and it contains no real ticket or link.
    assert result.slack is not None
    assert result.slack.dry_run is True
    assert all(ticket.dry_run and ticket.key is None for ticket in result.jira_tickets)
    assert all(ticket.url is None for ticket in result.jira_tickets)


def test_saved_runs_show_both_paths_of_the_pipeline():
    critical_counts = {
        sample.key: load_saved_run(sample).severity_counts()[Severity.CRITICAL]
        for sample in SAMPLES
    }
    assert critical_counts["integration_platform"] >= 1
    assert critical_counts["kubernetes_nginx"] >= 1
    healthy = load_saved_run(get_sample("healthy_with_warnings"))
    assert critical_counts["healthy_with_warnings"] == 0
    assert healthy.approval is None  # the approval gate was skipped
    assert healthy.jira_tickets == []
    skipped = {row.agent for row in healthy.trace if row.status is AgentStatus.SKIPPED}
    assert skipped == {"approval", "jira"}


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda sample: sample.key)
def test_committed_saved_run_is_masked_like_a_live_run(sample):
    saved = load_saved_run(sample)

    # The groups, the sample lines and the counts of masked values are those of a live run.
    assert saved.preprocess == preprocess_log(load_sample_text(sample))
    # No IP address of the sample log is left anywhere in the saved run.
    assert not re.search(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\w)", saved.model_dump_json())
