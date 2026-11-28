"""Run the OpsPilot analysis pipeline from the command line.

Examples::

    python run_cli.py                                  # analyse the first bundled sample
    python run_cli.py samples/kubernetes_nginx.log
    python run_cli.py my.log --runbook-out runbook.md

The command line always runs as a guest: nothing is posted to Slack, no JIRA
ticket is created and nothing is written to the database.
"""

import argparse
import logging
import sys
from pathlib import Path

from opspilot.config import Settings, load_settings
from opspilot.errors import OpsPilotError
from opspilot.graph import PipelineDeps
from opspilot.llm import OpenRouterLLM
from opspilot.logging_setup import configure_logging
from opspilot.models import (
    AgentStatus,
    AgentTrace,
    ApprovalDecision,
    Role,
    RunResult,
    sort_by_severity,
)
from opspilot.pipeline import PipelineRunner, RunStatus, new_run_id
from opspilot.samples import SAMPLES, SAMPLES_DIR
from opspilot.state import PIPELINE_STEPS
from opspilot.uploads import safe_filename, validate_upload

STEP_LABELS = {step.key: step.label for step in PIPELINE_STEPS}
DEFAULT_LOG = SAMPLES_DIR / SAMPLES[0].filename


def build_deps(settings: Settings) -> PipelineDeps:
    """Create the pipeline dependencies (a real LLM client when one is configured)."""
    llm = OpenRouterLLM(settings) if settings.llm_configured else None
    return PipelineDeps(settings=settings, llm=llm)


def print_trace_row(row: AgentTrace) -> None:
    """Print one line of the live trace."""
    label = STEP_LABELS.get(row.agent, row.agent)
    if row.status in (AgentStatus.RUNNING, AgentStatus.AWAITING_APPROVAL):
        print(f"  [{row.status.value.replace('_', ' ')}] {label}: {row.input_summary}")
    else:
        print(f"  [{row.status.value} in {row.duration_ms} ms] {label}: {row.output_summary}")


def print_report(result: RunResult) -> None:
    """Print the issues, the fixes and the runbook."""
    fixes = {fix.issue_id: fix for fix in result.remediations}
    print(f"\nISSUES ({len(result.issues)})")
    for issue in sort_by_severity(result.issues):
        print(f"\n  {issue.id} [{issue.severity.value.upper()}] {issue.title}")
        print(f"    service: {issue.affected_service} | category: {issue.category.value}")
        print(f"    seen {issue.occurrences} times | {issue.summary}")
        for line in issue.evidence_lines[:2]:
            print(f"    evidence: {line[:160]}")
        fix = fixes.get(issue.id)
        if fix is not None:
            print(f"    root cause ({fix.confidence:.0%} confident): {fix.root_cause_hypothesis}")
            for number, step in enumerate(fix.fix_steps, start=1):
                print(f"      {number}. {step}")
    if result.runbook is not None:
        print("\nRUNBOOK\n")
        print(result.runbook.markdown)
    print("\nINTEGRATIONS")
    for ticket in result.jira_tickets:
        mode = "dry run" if ticket.dry_run else "created"
        summary = ticket.payload.get("fields", {}).get("summary", "")
        print(f"  JIRA ticket for {ticket.issue_id} ({mode}): {summary}")
    if not result.jira_tickets:
        print("  JIRA: no tickets (no critical issue was approved)")
    if result.slack is not None:
        mode = "dry run" if result.slack.dry_run else "posted"
        print(f"  Slack ({mode}): {result.slack.payload.get('text', '')}")


def main(argv: list[str] | None = None) -> int:
    """Analyse one log file and print the result. Returns the process exit code."""
    parser = argparse.ArgumentParser(description="Analyse an ops log with OpsPilot (dry run).")
    parser.add_argument("log_file", nargs="?", type=Path, default=DEFAULT_LOG)
    parser.add_argument("--runbook-out", type=Path, help="also save the runbook to this file")
    parser.add_argument(
        "--reject-all",
        action="store_true",
        help="reject the critical issues at the approval gate (the default approves them all)",
    )
    args = parser.parse_args(argv)

    settings = load_settings()
    # Warnings and errors only, so the app's JSON log lines do not drown the report.
    configure_logging(settings.secret_values(), level=logging.WARNING)

    try:
        text = validate_upload(args.log_file.name, args.log_file.read_bytes(), Role.GUEST)
    except OSError:
        print(f"Could not read the file: {args.log_file}", file=sys.stderr)
        return 1
    except OpsPilotError as error:
        print(error.user_message, file=sys.stderr)
        return 1

    source_name = safe_filename(args.log_file.name)
    is_sample = args.log_file.resolve().parent == SAMPLES_DIR
    print(f"OpsPilot: analysing {source_name} as guest (dry run)\n")

    runner = PipelineRunner(build_deps(settings))
    run_id = new_run_id()
    runner.begin(
        run_id,
        raw_log=text,
        source_name=source_name,
        source_kind="sample" if is_sample else "upload",
        role=Role.GUEST,
    )
    for row in runner.advance(run_id):
        print_trace_row(row)
    if runner.status(run_id) is RunStatus.AWAITING_APPROVAL:
        # The approval gate. On the command line the decision comes from a flag.
        waiting = runner.pending_approval(run_id)
        approved = [] if args.reject_all else waiting
        print(
            f"  [decision] {len(approved)} of {len(waiting)} critical issue(s) approved (dry run)"
        )
        runner.decide(run_id, ApprovalDecision(approved_issue_ids=approved))
        for row in runner.advance(run_id):
            print_trace_row(row)
    result = runner.result(run_id)
    runner.forget(run_id)

    print_report(result)
    if args.runbook_out and result.runbook is not None:
        args.runbook_out.write_text(result.runbook.markdown, encoding="utf-8")
        print(f"\nRunbook saved to {args.runbook_out}")
    if result.error:
        print(f"\nThe run stopped early: {result.error}", file=sys.stderr)
        return 1
    print(f"\nDone in {result.total_duration_ms() / 1000:.1f} s.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
