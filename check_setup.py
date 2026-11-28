"""Check that every external service OpsPilot uses is set up correctly.

    python check_setup.py           # safe: sends nothing visible anywhere
    python check_setup.py --live    # also posts ONE Slack test message and
                                    # creates ONE JIRA ticket labelled opspilot-test

Each service is tested on its own and gets a clear PASS or FAIL line. Secrets
are never printed. The exit code is 0 only when every check passed.
"""

import argparse
import logging
import time
from collections.abc import Callable

from pydantic import BaseModel, ConfigDict

from opspilot.agents.jira_agent import BASE_LABEL, TEST_LABEL
from opspilot.config import Settings, load_settings
from opspilot.errors import OpsPilotError
from opspilot.integrations import jira, slack
from opspilot.integrations.http import CheckResult
from opspilot.llm import OpenRouterLLM
from opspilot.logging_setup import configure_logging
from opspilot.models import Category, Issue, Role, Severity
from opspilot.storage.db import get_engine
from opspilot.storage.repository import Storage
from opspilot.storage.schema import Base


class _Ping(BaseModel):
    """The smallest possible structured answer, used to test a model."""

    model_config = ConfigDict(extra="forbid")

    ok: bool


def check_configuration(settings: Settings) -> CheckResult:
    """Report configuration problems found while loading the settings."""
    if settings.problems:
        return CheckResult(False, " ".join(settings.problems))
    return CheckResult(True, "all values that are set have a valid format")


def check_openrouter(settings: Settings) -> CheckResult:
    """Ask each configured model for one tiny structured answer."""
    if not settings.llm_configured:
        return CheckResult(False, "not configured (OPENROUTER_API_KEY and OPENROUTER_MODEL)")
    if not settings.openrouter_fallback_model:
        return CheckResult(False, "OPENROUTER_FALLBACK_MODEL is not set")
    details = []
    for label, model in (
        ("primary", settings.openrouter_model),
        ("fallback", settings.openrouter_fallback_model),
    ):
        # Test each model alone, so a working primary cannot hide a broken fallback.
        single = settings.model_copy(
            update={"openrouter_model": model, "openrouter_fallback_model": None}
        )
        started = time.perf_counter()
        try:
            OpenRouterLLM(single).generate(
                system="Reply with the requested JSON only.",
                user="Set ok to true.",
                schema=_Ping,
            )
        except OpsPilotError:
            return CheckResult(False, f"{label} model {model} did not return a valid answer")
        details.append(f"{label} {model} answered in {time.perf_counter() - started:.1f}s")
    return CheckResult(True, "; ".join(details))


def check_database(settings: Settings) -> CheckResult:
    """Connect to the database and confirm that the tables exist."""
    if not settings.database_configured:
        return CheckResult(False, "not configured (DATABASE_URL)")
    engine = get_engine(settings)
    if engine is None:
        return CheckResult(False, "DATABASE_URL is set, but it is not a usable database address")
    storage = Storage(engine)
    if not storage.ping():
        return CheckResult(False, "could not connect")
    if storage.list_incidents(page_size=1) is None:
        expected = ", ".join(sorted(Base.metadata.tables))
        return CheckResult(
            False, f"connected, but tables are missing ({expected}): run the migration"
        )
    return CheckResult(True, "connected, tables are present")


def live_slack_post(settings: Settings) -> CheckResult:
    """Post one real test message to Slack."""
    payload = {"text": "OpsPilot setup check: the Slack webhook works. (test message)"}
    result = slack.post_to_slack(payload, role=Role.OPERATOR, settings=settings)
    return CheckResult(not result.dry_run, result.note)


def live_jira_ticket(settings: Settings) -> CheckResult:
    """Create one real JIRA ticket labelled as a test."""
    issue = Issue(
        id="ISSUE-0",
        title="OpsPilot setup check (test ticket, safe to delete)",
        category=Category.OTHER,
        severity=Severity.CRITICAL,
        affected_service="opspilot",
        summary="Created by check_setup.py --live to prove that ticket creation works.",
        group_ids=["G0"],
        evidence_lines=["check_setup.py --live"],
        occurrences=1,
    )
    try:
        issue_type = jira.choose_issue_type(jira.fetch_issue_type_names(settings))
    except OpsPilotError:
        return CheckResult(False, "could not read the project's issue types")
    ticket = jira.create_ticket(
        issue,
        None,
        role=Role.OPERATOR,
        settings=settings,
        issue_type=issue_type,
        labels=[BASE_LABEL, TEST_LABEL],
    )
    detail = f"created {ticket.key}" if ticket.key else ticket.note
    return CheckResult(not ticket.dry_run, detail)


def run_checks(settings: Settings, *, live: bool) -> list[tuple[str, CheckResult]]:
    """Run every check, one after the other, and collect the results."""
    checks: list[tuple[str, Callable[[Settings], CheckResult]]] = [
        ("Configuration", check_configuration),
        ("OpenRouter", check_openrouter),
        ("Slack", slack.check_connection),
        ("JIRA", jira.check_connection),
        ("Database", check_database),
    ]
    if live:
        checks += [("Slack (live post)", live_slack_post), ("JIRA (live ticket)", live_jira_ticket)]
    results = []
    for name, check in checks:
        try:
            result = check(settings)
        except Exception as error:  # a broken check must not stop the others
            result = CheckResult(False, f"check crashed ({type(error).__name__})")
        results.append((name, result))
        print(f"[{'PASS' if result.ok else 'FAIL'}] {name:<18} {result.detail}")
    return results


def main(argv: list[str] | None = None) -> int:
    """Run the checks and return the process exit code."""
    parser = argparse.ArgumentParser(description="Check the OpsPilot setup.")
    parser.add_argument(
        "--live",
        action="store_true",
        help="also post one Slack test message and create one JIRA test ticket",
    )
    args = parser.parse_args(argv)

    settings = load_settings()
    # Only errors, so the PASS/FAIL lines stay readable.
    configure_logging(settings.secret_values(), level=logging.ERROR)
    print(
        "OpsPilot setup check"
        + (" (LIVE: will post to Slack and create a ticket)" if args.live else "")
    )
    results = run_checks(settings, live=args.live)
    failed = [name for name, result in results if not result.ok]
    print("\nAll checks passed." if not failed else f"\n{len(failed)} check(s) failed.")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
