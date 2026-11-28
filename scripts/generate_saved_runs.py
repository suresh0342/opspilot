"""Record a real run of every bundled sample for "Replay saved run".

    python scripts/generate_saved_runs.py

This calls the real LLM (three analyses, a fraction of a cent). Everything
else is a dry run: the runs are made as a guest, with Slack, JIRA and the
database switched off, so nothing is sent or stored and the recordings contain
no real URLs, channel names or ticket keys.
"""

import sys
from pathlib import Path

# Allow "python scripts/generate_saved_runs.py" from the project folder.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from opspilot.config import load_settings
from opspilot.graph import PipelineDeps
from opspilot.llm import OpenRouterLLM
from opspilot.logging_setup import configure_logging
from opspilot.models import ApprovalDecision, Role
from opspilot.pipeline import PipelineRunner, RunStatus
from opspilot.replay import save_run
from opspilot.samples import SAMPLES, Sample, load_sample_text

# Neutral values shown in the recorded dry-run payloads.
DEMO_SETTINGS = {
    "slack_webhook_url": None,
    "slack_channel_name": "#ops-alerts",
    "jira_base_url": None,
    "jira_email": None,
    "jira_api_token": None,
    "jira_project_key": "OPS",
    "database_url": None,
}


def record(sample: Sample, runner: PipelineRunner) -> bool:
    """Run one sample to the end (approving every critical issue) and save the result."""
    run_id = f"saved-{sample.key}"
    runner.begin(
        run_id,
        raw_log=load_sample_text(sample),
        source_name=sample.filename,
        source_kind="sample",
        role=Role.GUEST,
    )
    for _row in runner.advance(run_id):
        pass
    if runner.status(run_id) is RunStatus.AWAITING_APPROVAL:
        approved = runner.pending_approval(run_id)
        runner.decide(run_id, ApprovalDecision(approved_issue_ids=approved))
        for _row in runner.advance(run_id):
            pass
    result = runner.result(run_id)
    runner.forget(run_id)
    if result.error:
        print(f"[FAIL] {sample.key}: {result.error}")
        return False
    path = save_run(sample, result)
    seconds = result.total_duration_ms() / 1000
    print(f"[ OK ] {sample.key}: {len(result.issues)} issues in {seconds:.1f} s -> {path.name}")
    return True


def main() -> int:
    """Record all samples. Returns the process exit code."""
    settings = load_settings()
    configure_logging(settings.secret_values())
    if not settings.llm_configured:
        print("OPENROUTER_API_KEY and OPENROUTER_MODEL must be set to record runs.")
        return 1
    demo_settings = settings.model_copy(update=DEMO_SETTINGS)
    runner = PipelineRunner(PipelineDeps(settings=demo_settings, llm=OpenRouterLLM(settings)))
    results = [record(sample, runner) for sample in SAMPLES]
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
