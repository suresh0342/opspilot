"""JIRA Agent: creates one ticket for every approved critical issue.

This agent decides *which* issues get a ticket (critical and approved by a
human at the approval gate) and how the tickets are labelled. Whether a ticket
is really created or only shown as a dry run is decided inside
``opspilot.integrations.jira``, where the role is enforced: guests always get
dry runs.
"""

import logging

from opspilot.audit import AuditFn, no_audit
from opspilot.config import Settings
from opspilot.errors import ExternalCallError
from opspilot.integrations import jira
from opspilot.logging_setup import get_logger, log_event
from opspilot.models import ApprovalDecision, Issue, JiraTicket, Remediation, Role, Severity

logger = get_logger(__name__)

# Every ticket made by OpsPilot carries this label.
BASE_LABEL = "opspilot"
# Extra label for tickets made from the bundled sample logs. They are test
# data, and the label makes them easy to find and delete.
TEST_LABEL = "opspilot-test"
SAMPLE_SOURCE_KIND = "sample"


def _issue_type_for_batch(role: Role, settings: Settings) -> str:
    """Decide the issue type once, for all tickets of a run.

    Only a real run asks JIRA which issue types the project offers. A dry run
    sends nothing, so JIRA is not contacted at all and the default is used.
    """
    if jira.dry_run_reason(role, settings) is not None:
        return jira.DEFAULT_ISSUE_TYPE
    try:
        return jira.choose_issue_type(jira.fetch_issue_type_names(settings))
    except ExternalCallError:
        log_event(logger, "jira_issue_type_lookup_failed", level=logging.WARNING)
        return jira.DEFAULT_ISSUE_TYPE


def create_jira_tickets(
    issues: list[Issue],
    remediations: list[Remediation],
    approval: ApprovalDecision,
    *,
    role: Role,
    settings: Settings,
    source_kind: str,
    audit: AuditFn = no_audit,
) -> list[JiraTicket]:
    """Create a JIRA ticket for every issue that is critical and approved. Never raises.

    Approved IDs that are not critical or do not exist are ignored. An ID that
    is listed as both approved and rejected counts as rejected: when the
    decision is unclear, no ticket is the safe choice.

    Args:
        issues: all issues of the run.
        remediations: the proposed fixes. Each one names its issue in ``issue_id``.
        approval: the human decision from the approval gate.
        role: who is using the app. Guests always get dry-run tickets.
        settings: the app settings.
        source_kind: ``"sample"`` for a bundled demo log, ``"upload"`` otherwise.
        audit: records every ticket that was really created.

    Returns:
        One result per approved critical issue, in the order of ``issues``.
        The list is empty when nothing was approved.
    """
    # A rejection wins over an approval of the same issue.
    approved_ids = set(approval.approved_issue_ids) - set(approval.rejected_issue_ids)
    approved_critical = [
        issue
        for issue in issues
        if issue.severity == Severity.CRITICAL and issue.id in approved_ids
    ]
    if not approved_critical:
        return []

    labels = [BASE_LABEL, TEST_LABEL] if source_kind == SAMPLE_SOURCE_KIND else [BASE_LABEL]
    issue_type = _issue_type_for_batch(role, settings)
    remediation_by_issue = {remediation.issue_id: remediation for remediation in remediations}
    tickets = [
        jira.create_ticket(
            issue,
            remediation_by_issue.get(issue.id),
            role=role,
            settings=settings,
            issue_type=issue_type,
            labels=labels,
            audit=audit,
        )
        for issue in approved_critical
    ]
    created = sum(1 for ticket in tickets if not ticket.dry_run)
    log_event(logger, "jira_agent_finished", tickets=len(tickets), created=created)
    return tickets
