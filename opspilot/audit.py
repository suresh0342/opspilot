"""Audit vocabulary: the security-relevant actions OpsPilot records.

The audit log answers "who did what, to what, and when". Code that performs an
audited action receives an ``AuditFn`` and calls it. In the app this is
``Storage.record_audit`` (which writes to the database); in tests it can be any
function that collects the calls.
"""

from enum import StrEnum
from typing import Protocol


class AuditAction(StrEnum):
    """Every action that is written to the audit log."""

    SIGN_IN_SUCCESS = "sign_in_success"
    SIGN_IN_FAILURE = "sign_in_failure"
    TICKET_APPROVED = "ticket_approved"
    TICKET_REJECTED = "ticket_rejected"
    SLACK_POST = "slack_post"
    JIRA_TICKET_CREATED = "jira_ticket_created"


# Used as the actor for events that happen before anyone is signed in
# (a failed operator sign-in).
ANONYMOUS_ACTOR = "anonymous"

# Every value allowed in the audit log's "actor role" column.
AUDIT_ACTORS: tuple[str, ...] = ("guest", "operator", ANONYMOUS_ACTOR)


class AuditFn(Protocol):
    """A function that records one audit entry. It must never raise."""

    def __call__(self, actor_role: str, action: AuditAction, target: str) -> object:
        """Record that ``actor_role`` performed ``action`` on ``target``."""
        ...


def no_audit(actor_role: str, action: AuditAction, target: str) -> None:
    """Do nothing. The default when no audit log is connected."""
