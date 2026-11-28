"""Small builders for test data, shared by all test modules.

Every value here is fake. Nothing in this file is a real credential.
"""

from datetime import UTC, datetime

from argon2 import PasswordHasher

from opspilot.config import (
    MIN_HASH_MEMORY_KIB,
    MIN_HASH_PARALLELISM,
    MIN_HASH_TIME_COST,
    Settings,
    build_settings,
)
from opspilot.models import (
    AgentStatus,
    AgentTrace,
    ApprovalDecision,
    Category,
    ErrorGroup,
    Issue,
    JiraTicket,
    PreprocessResult,
    Remediation,
    Role,
    Runbook,
    RunbookOutput,
    RunbookSection,
    RunResult,
    Severity,
    SlackResult,
)

FAKE_ENV: dict[str, str] = {
    "OPENROUTER_API_KEY": "test-openrouter-key",
    "OPENROUTER_MODEL": "test-provider/primary-model",
    "OPENROUTER_FALLBACK_MODEL": "other-provider/fallback-model",
    "SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/TEST/TEST/TEST",
    "SLACK_CHANNEL_NAME": "ops-alerts",
    "JIRA_BASE_URL": "https://example-team.atlassian.net",
    "JIRA_EMAIL": "ops@example.test",
    "JIRA_API_TOKEN": "test-jira-token",
    "JIRA_PROJECT_KEY": "OPS",
    "OPERATOR_USERNAME": "operator",
    "DATABASE_URL": "sqlite://",
}

# argon2 is slow on purpose. This hasher uses the lowest cost that config.py
# accepts for OPERATOR_PASSWORD_HASH, so one hash takes about 15 ms.
_MINIMUM_COST_HASHER = PasswordHasher(
    time_cost=MIN_HASH_TIME_COST,
    memory_cost=MIN_HASH_MEMORY_KIB,
    parallelism=MIN_HASH_PARALLELISM,
)


def make_settings(**overrides: str | None) -> Settings:
    """Build fully configured fake settings.

    Pass an environment key to change it, or ``KEY=None`` to remove it, for
    example ``make_settings(SLACK_WEBHOOK_URL=None)``.
    """
    return build_settings({**FAKE_ENV, **overrides})


def make_password_hash(password: str) -> str:
    """Return an argon2id hash of ``password`` that the settings accept.

    Use it for ``OPERATOR_PASSWORD_HASH``, for example
    ``make_settings(OPERATOR_PASSWORD_HASH=make_password_hash("test-password"))``.
    The hash has exactly the minimum cost, which keeps the tests fast.
    """
    return _MINIMUM_COST_HASHER.hash(password)


def make_group(**overrides) -> ErrorGroup:
    values = {
        "group_id": "G1",
        "signature": "connection pool exhausted after <N> ms",
        "level": "ERROR",
        "service": "orders-api",
        "count": 14,
        "first_seen": "2026-11-20T02:14:07Z",
        "last_seen": "2026-11-20T02:31:55Z",
        "sample_lines": [
            "2026-11-20T02:14:07Z ERROR [orders-api] connection pool exhausted after 30000 ms"
        ],
    }
    return ErrorGroup(**{**values, **overrides})


def make_preprocess(groups: list[ErrorGroup] | None = None, **overrides) -> PreprocessResult:
    groups = groups if groups is not None else [make_group()]
    values = {
        "total_lines": 120,
        "parsed_lines": 118,
        "level_counts": {"INFO": 90, "WARN": 12, "ERROR": 18},
        "groups": groups,
        "total_groups": len(groups),
        "truncated": False,
        "notes": [],
    }
    return PreprocessResult(**{**values, **overrides})


def make_issue(**overrides) -> Issue:
    values = {
        "id": "ISSUE-1",
        "title": "Database connection pool exhausted",
        "category": Category.RESOURCE_EXHAUSTION,
        "severity": Severity.CRITICAL,
        "affected_service": "orders-api",
        "summary": "The orders API cannot get database connections, so requests fail.",
        "group_ids": ["G1"],
        "evidence_lines": [
            "2026-11-20T02:14:07Z ERROR [orders-api] connection pool exhausted after 30000 ms"
        ],
        "occurrences": 14,
        "first_seen": "2026-11-20T02:14:07Z",
        "last_seen": "2026-11-20T02:31:55Z",
    }
    return Issue(**{**values, **overrides})


def make_remediation(**overrides) -> Remediation:
    values = {
        "issue_id": "ISSUE-1",
        "root_cause_hypothesis": "A slow query holds connections longer than the pool timeout.",
        "fix_steps": ["Find and stop the slow query", "Raise the pool size from 10 to 20"],
        "rationale": "Freeing connections lets waiting requests proceed.",
        "confidence": 0.8,
    }
    return Remediation(**{**values, **overrides})


def make_runbook_output(**overrides) -> RunbookOutput:
    values = {
        "title": "Runbook: orders-api incident",
        "overview": "The orders API ran out of database connections.",
        "sections": [
            RunbookSection(heading="Stabilise", steps=["Stop the slow query", "Restart the pool"])
        ],
    }
    return RunbookOutput(**{**values, **overrides})


def make_run_result(**overrides) -> RunResult:
    """A complete finished run with one critical issue, in dry-run mode."""
    issue = make_issue()
    values = {
        "run_id": "run-test-1",
        "source_name": "example.log",
        "source_kind": "upload",
        "role": Role.GUEST,
        "started_at": datetime(2026, 11, 20, 3, 0, 0, tzinfo=UTC),
        "finished_at": datetime(2026, 11, 20, 3, 0, 9, tzinfo=UTC),
        "preprocess": make_preprocess(),
        "issues": [issue],
        "remediations": [make_remediation()],
        "runbook": Runbook(
            title="Runbook: orders-api incident", markdown="# Runbook\n\n- [ ] Step"
        ),
        "approval": ApprovalDecision(approved_issue_ids=[issue.id]),
        "jira_tickets": [
            JiraTicket(issue_id=issue.id, dry_run=True, payload={"fields": {}}, note="Dry run")
        ],
        "slack": SlackResult(dry_run=True, channel="#ops-alerts", payload={"text": "summary"}),
        "trace": [
            AgentTrace(agent="preprocessor", status=AgentStatus.DONE, duration_ms=12),
            AgentTrace(agent="classifier", status=AgentStatus.DONE, duration_ms=2400),
        ],
    }
    return RunResult(**{**values, **overrides})
