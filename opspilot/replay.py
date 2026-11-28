"""Saved runs: recorded results of the bundled samples.

"Replay saved run" shows one of these recordings step by step. It needs no LLM
call, no Slack, no JIRA and no database, so the app can always demonstrate the
whole flow, even when the AI service is down or the guest quota is used up.

The recordings are created with ``scripts/generate_saved_runs.py`` and are
committed to the repository in the ``saved_runs`` folder.
"""

from pathlib import Path

from pydantic import ValidationError

from opspilot.config import PROJECT_ROOT
from opspilot.logging_setup import get_logger, log_event
from opspilot.models import RunResult
from opspilot.samples import Sample

logger = get_logger(__name__)

SAVED_RUNS_DIR = PROJECT_ROOT / "saved_runs"


def saved_run_path(sample: Sample) -> Path:
    """Return where the saved run of a sample is stored."""
    return SAVED_RUNS_DIR / f"{sample.key}.json"


def load_saved_run(sample: Sample) -> RunResult | None:
    """Return the saved run of a sample, or None when it is missing or unreadable.

    The file is validated like any other input, so a damaged recording can
    never break the page: it simply counts as "no saved run".
    """
    path = saved_run_path(sample)
    try:
        return RunResult.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValidationError) as error:
        log_event(
            logger, "saved_run_unreadable", sample=sample.key, error_type=type(error).__name__
        )
        return None


def save_run(sample: Sample, result: RunResult) -> Path:
    """Write a run as the saved run of a sample and return the file path."""
    SAVED_RUNS_DIR.mkdir(parents=True, exist_ok=True)
    path = saved_run_path(sample)
    path.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return path
