"""JIRA client: builds ticket payloads and creates tickets (Jira Cloud, REST API v3).

* ``build_description_adf`` and ``build_issue_payload`` turn an issue and its
  remediation into the JSON body JIRA expects. The description is written in
  the Atlassian Document Format (ADF), JIRA's JSON format for rich text.
* ``create_ticket`` sends that body. When a real call is not allowed (guest
  session), not possible (JIRA is not configured) or does not work, it returns
  a "dry run" instead: the exact payload plus a friendly note that says why no
  ticket was created. It never raises.
* ``fetch_issue_type_names`` and ``choose_issue_type`` find the issue type to
  use: "Bug" if the project has it, otherwise "Task".
* ``check_connection`` tests the credentials and the project without creating
  anything.

The rule "guests never call JIRA" is enforced here (see ``dry_run_reason``), so
no caller can bypass it by mistake. Calls sign in with HTTP basic auth (account
email + API token). Neither value is ever logged or put into a note.
"""

import logging
from typing import Any

import httpx
from pydantic import BaseModel, Field, ValidationError

from opspilot.audit import AuditAction, AuditFn, no_audit
from opspilot.config import Settings
from opspilot.errors import ExternalCallError
from opspilot.integrations.http import CheckResult, request_with_retry
from opspilot.logging_setup import get_logger, log_event
from opspilot.models import Issue, JiraTicket, Remediation, Role, Severity, clean_text

logger = get_logger(__name__)

DEFAULT_ISSUE_TYPE = "Task"
PREFERRED_ISSUE_TYPE = "Bug"

PRIORITY_BY_SEVERITY = {
    Severity.CRITICAL: "Highest",
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
}

# JIRA's limit for the summary (the one-line title of a ticket).
MAX_SUMMARY_LENGTH = 255
# Shown in the payload of a dry run when no project key is configured.
UNKNOWN_PROJECT_KEY = "NOT-CONFIGURED"
# Written to the audit log, after the project key, for a ticket whose key JIRA did not send.
KEY_UNKNOWN = "(key unknown)"
DESCRIPTION_FOOTER = "Created by OpsPilot. Review before acting."

_API = "/rest/api/3"
_JSON_HEADERS = {"Accept": "application/json", "Content-Type": "application/json"}
_WOULD_HAVE_CREATED = "This is the ticket that would have been created."


# --------------------------------------------------------------------------
# What JIRA sends back. Answers from outside are validated like all other
# data: only the fields used here are read, and a wrong shape is rejected.
# --------------------------------------------------------------------------


class _IssueType(BaseModel):
    """One entry of a project's list of issue types."""

    name: str
    subtask: bool = False


class _IssueTypeList(BaseModel):
    """The answer to "which issue types can be created in this project?"."""

    issue_types: list[_IssueType] = Field(alias="issueTypes")


class _CreatedIssue(BaseModel):
    """The answer after a ticket was created.

    The key becomes part of a link, so it is only accepted when it has exactly
    the shape of a ticket key such as ``OPS-12``.
    """

    key: str = Field(pattern=r"^[A-Z][A-Z0-9_]+-[0-9]+$")


class _ErrorAnswer(BaseModel):
    """JIRA's error body: general messages plus one message per rejected field."""

    error_messages: list[str] = Field(default_factory=list, alias="errorMessages")
    errors: dict[str, Any] = Field(default_factory=dict)


# --------------------------------------------------------------------------
# The ticket body
#
# An ADF document is a tree of nodes (plain dicts). Block nodes such as
# paragraphs, headings and lists contain inline text nodes.
# --------------------------------------------------------------------------


def _text(text: str, mark: str | None = None) -> list[dict[str, Any]]:
    """Return ``text`` as a list of ADF text nodes: one node, or none for empty text.

    JIRA rejects a document that contains a text node with empty text. Every
    text node is created here, so that can never happen. ``mark`` is an
    optional style: ``"strong"`` (bold) or ``"em"`` (italic).
    """
    if not text:
        return []
    node: dict[str, Any] = {"type": "text", "text": text}
    if mark is not None:
        node["marks"] = [{"type": mark}]
    return [node]


def _paragraph(text: str, mark: str | None = None) -> dict[str, Any]:
    """Build a paragraph that holds ``text``."""
    return {"type": "paragraph", "content": _text(text, mark)}


def _heading(text: str) -> dict[str, Any]:
    """Build a section heading (ADF heading levels go from 1, the largest, to 6)."""
    return {"type": "heading", "attrs": {"level": 3}, "content": _text(text)}


def _list(kind: str, paragraphs: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a ``bulletList`` or an ``orderedList`` with one item per paragraph."""
    items = [{"type": "listItem", "content": [paragraph]} for paragraph in paragraphs]
    return {"type": kind, "content": items}


def _facts(issue: Issue) -> list[dict[str, Any]]:
    """Build one "Label: value" paragraph per known fact about the issue."""
    facts = [
        ("Severity", issue.severity.value),
        ("Category", issue.category.value.replace("_", " ")),
        ("Affected service", issue.affected_service),
        ("Occurrences", str(issue.occurrences)),
        ("First seen", issue.first_seen),
        ("Last seen", issue.last_seen),
    ]
    return [
        {"type": "paragraph", "content": [*_text(f"{label}: ", "strong"), *_text(value)]}
        for label, value in facts
        if value  # the first and last time are not always known
    ]


def build_description_adf(issue: Issue, remediation: Remediation | None) -> dict[str, Any]:
    """Build the ticket description as an ADF document.

    The text comes from the log and from the LLM, so it is untrusted. That is
    safe here without escaping: an ADF text node is plain text, and JIRA does
    not interpret any markup inside it.

    Args:
        issue: the issue the ticket is about.
        remediation: the proposed fix. Without one, the fix sections are left out.
    """
    content = [_paragraph(issue.summary), _list("bulletList", _facts(issue))]

    evidence = "\n".join(issue.evidence_lines)
    if evidence:
        content += [_heading("Evidence"), {"type": "codeBlock", "content": _text(evidence)}]

    if remediation is not None:
        confidence = f"(confidence: {remediation.confidence:.0%})"
        content += [
            _heading("Root cause hypothesis"),
            _paragraph(f"{remediation.root_cause_hypothesis} {confidence}"),
            _heading("Fix steps"),
            _list("orderedList", [_paragraph(step) for step in remediation.fix_steps]),
            _heading("Rationale"),
            _paragraph(remediation.rationale),
        ]

    content.append(_paragraph(DESCRIPTION_FOOTER, "em"))
    return {"version": 1, "type": "doc", "content": content}


def build_issue_payload(
    issue: Issue,
    remediation: Remediation | None,
    *,
    project_key: str,
    issue_type: str,
    labels: list[str],
    include_priority: bool = True,
) -> dict[str, Any]:
    """Build the JSON body for JIRA's "create issue" call.

    Args:
        issue: the issue the ticket is about.
        remediation: the proposed fix, if there is one.
        project_key: key of the JIRA project, for example ``"OPS"``.
        issue_type: name of the issue type, for example ``"Task"``.
        labels: labels for the ticket. JIRA does not allow spaces in a label.
        include_priority: set to False for projects that reject the priority field.
    """
    title = f"[{issue.severity.value.upper()}] {issue.title}"
    fields: dict[str, Any] = {
        "project": {"key": project_key},
        # clean_text makes the title a single line and shortens it to JIRA's limit.
        "summary": clean_text(title, MAX_SUMMARY_LENGTH),
        "description": build_description_adf(issue, remediation),
        "issuetype": {"name": issue_type},
        "labels": list(labels),
    }
    if include_priority:
        fields["priority"] = {"name": PRIORITY_BY_SEVERITY[issue.severity]}
    return {"fields": fields}


# --------------------------------------------------------------------------
# Talking to JIRA
# --------------------------------------------------------------------------


def dry_run_reason(role: Role, settings: Settings) -> str | None:
    """Say why JIRA must not be called, or return ``None`` when a real call is allowed.

    This is the one place that decides between a real call and a dry run. The
    role is checked first: a guest must never cause a real call, whatever else
    is true.
    """
    if role != Role.OPERATOR:
        return f"Guest session: guests never create JIRA tickets. {_WOULD_HAVE_CREATED}"
    if not settings.jira_configured:
        return f"JIRA is not configured, so nothing was sent. {_WOULD_HAVE_CREATED}"
    return None


def _call_jira(
    settings: Settings, method: str, path: str, *, json: dict[str, Any] | None = None
) -> httpx.Response:
    """Send one request to JIRA, signed in with the account email and the API token.

    Raises:
        ExternalCallError: JIRA is not configured or could not be reached.
    """
    # Checked value by value (not with settings.jira_configured), so the code
    # below can rely on each of them being present.
    if (
        settings.jira_base_url is None
        or settings.jira_email is None
        or settings.jira_api_token is None
        or settings.jira_project_key is None
    ):
        raise ExternalCallError("JIRA is not configured.")
    return request_with_retry(
        method,
        f"{settings.jira_base_url}{path}",
        json=json,
        auth=(settings.jira_email, settings.jira_api_token.get_secret_value()),
        headers=_JSON_HEADERS,
    )


def choose_issue_type(names: list[str]) -> str:
    """Pick the issue type for new tickets from the types a project offers.

    "Bug" is preferred, then "Task", then the project's first type. For an
    empty list the answer is the default, "Task".
    """
    for wanted in (PREFERRED_ISSUE_TYPE, DEFAULT_ISSUE_TYPE):
        if wanted in names:
            return wanted
    return names[0] if names else DEFAULT_ISSUE_TYPE


def fetch_issue_type_names(settings: Settings) -> list[str]:
    """Ask JIRA which issue types can be created in the configured project.

    Sub-task types are left out: a sub-task cannot exist without a parent ticket.

    Raises:
        ExternalCallError: JIRA is not configured, could not be reached or did
            not send a usable list.
    """
    project_key = settings.jira_project_key
    response = _call_jira(settings, "GET", f"{_API}/issue/createmeta/{project_key}/issuetypes")
    if response.status_code != 200:
        log_event(
            logger,
            "jira_issue_types_rejected",
            level=logging.WARNING,
            status_code=response.status_code,
        )
        raise ExternalCallError(
            f"JIRA did not list the issue types of project {project_key} "
            f"(HTTP {response.status_code})."
        )
    try:
        answer = _IssueTypeList.model_validate_json(response.content)
    except ValidationError:
        # "from None": the validation error would repeat JIRA's raw answer.
        raise ExternalCallError("JIRA sent a list of issue types that could not be read.") from None
    return [issue_type.name for issue_type in answer.issue_types if not issue_type.subtask]


def _blames_priority(response: httpx.Response) -> bool:
    """Return True when JIRA's error answer says that the priority field is the problem."""
    try:
        answer = _ErrorAnswer.model_validate_json(response.content)
    except ValidationError:
        return False
    return "priority" in answer.errors or any(
        "priority" in message.lower() for message in answer.error_messages
    )


def _read_ticket_key(response: httpx.Response) -> str | None:
    """Return the key of the created ticket, or ``None`` when the answer has no valid key."""
    try:
        return _CreatedIssue.model_validate_json(response.content).key
    except ValidationError:
        return None


def _dry_run(issue: Issue, payload: dict[str, Any], note: str) -> JiraTicket:
    """Build the result for "no ticket was created"."""
    return JiraTicket(issue_id=issue.id, dry_run=True, payload=payload, note=note)


def create_ticket(
    issue: Issue,
    remediation: Remediation | None,
    *,
    role: Role,
    settings: Settings,
    issue_type: str,
    labels: list[str],
    audit: AuditFn = no_audit,
) -> JiraTicket:
    """Create one JIRA ticket, or return it as a dry run. Never raises.

    Args:
        issue: the issue the ticket is about.
        remediation: the proposed fix, if there is one.
        role: who is using the app. Only an operator can create a real ticket.
        settings: the app settings (JIRA address, credentials and project key).
        issue_type: name of the issue type, for example ``"Task"``.
        labels: labels for the ticket. JIRA does not allow spaces in a label.
        audit: called once after a ticket was really created, to record it in
            the audit log.

    Returns:
        The outcome. ``dry_run`` is True when no ticket was created, and
        ``note`` then says why. ``payload`` is always the exact JSON body.
    """
    project_key = settings.jira_project_key or UNKNOWN_PROJECT_KEY
    payload = build_issue_payload(
        issue, remediation, project_key=project_key, issue_type=issue_type, labels=labels
    )
    # A guest session or missing settings: stop here, before any call is made.
    reason = dry_run_reason(role, settings)
    if reason is not None:
        return _dry_run(issue, payload, reason)

    priority_dropped = False
    try:
        response = _call_jira(settings, "POST", f"{_API}/issue", json=payload)
        if response.status_code == 400 and _blames_priority(response):
            # Some projects do not use the priority field. Try once more
            # without it, and keep the severity visible as a label instead.
            log_event(logger, "jira_priority_rejected")
            priority_dropped = True
            payload = build_issue_payload(
                issue,
                remediation,
                project_key=project_key,
                issue_type=issue_type,
                labels=[*labels, f"severity-{issue.severity.value}"],
                include_priority=False,
            )
            response = _call_jira(settings, "POST", f"{_API}/issue", json=payload)
    except ExternalCallError:
        log_event(logger, "jira_ticket_failed", level=logging.WARNING)
        note = f"JIRA could not be reached, so no ticket was created. {_WOULD_HAVE_CREATED}"
        return _dry_run(issue, payload, note)

    # JIRA confirms a new ticket with status 201 and the key of the ticket.
    if response.status_code != 201:
        log_event(
            logger, "jira_ticket_rejected", level=logging.WARNING, status_code=response.status_code
        )
        note = f"JIRA did not create the ticket (HTTP {response.status_code}). "
        return _dry_run(issue, payload, note + _WOULD_HAVE_CREATED)
    key = _read_ticket_key(response)
    if key is None:
        # JIRA answered "created", so the ticket very likely exists. It is reported
        # and audited as created. Without a valid key it only cannot be linked.
        log_event(logger, "jira_ticket_key_invalid", level=logging.WARNING)
        audit(Role.OPERATOR.value, AuditAction.JIRA_TICKET_CREATED, f"{project_key} {KEY_UNKNOWN}")
        note = (
            "JIRA created the ticket but did not send back a valid ticket key, so it "
            "cannot be linked here. Look for it on the JIRA board before trying again."
        )
        return JiraTicket(issue_id=issue.id, dry_run=False, payload=payload, note=note)

    audit(Role.OPERATOR.value, AuditAction.JIRA_TICKET_CREATED, key)
    log_event(logger, "jira_ticket_created")
    note = f"Created {key}."
    if priority_dropped:
        note += " The project does not accept a priority, so the severity was added as a label."
    return JiraTicket(
        issue_id=issue.id,
        dry_run=False,
        key=key,
        url=f"{settings.jira_base_url}/browse/{key}",
        payload=payload,
        note=note,
    )


def check_connection(settings: Settings) -> CheckResult:
    """Check the credentials and the project, without creating anything in JIRA."""
    if not settings.jira_configured:
        return CheckResult(False, "not configured")
    try:
        myself = _call_jira(settings, "GET", f"{_API}/myself")
        if myself.status_code != 200:
            return CheckResult(
                False,
                f"sign-in failed (HTTP {myself.status_code}): check JIRA_EMAIL and JIRA_API_TOKEN",
            )
        issue_type = choose_issue_type(fetch_issue_type_names(settings))
    except ExternalCallError as error:
        return CheckResult(False, error.user_message)
    return CheckResult(
        True, f"project {settings.jira_project_key} reachable, issue type: {issue_type}"
    )
