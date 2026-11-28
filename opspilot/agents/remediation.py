"""Remediation Agent: proposes a root cause and fix steps for every issue.

One LLM call covers all issues. Code then checks that the answer contains
exactly one remediation per issue, so every issue shown to the user has a fix
and no fix belongs to an issue that does not exist.
"""

from collections import Counter

from opspilot.errors import InvalidOutputError
from opspilot.llm import StructuredLLM, generate_validated
from opspilot.models import Issue, Remediation, RemediationOutput
from opspilot.prompts import REMEDIATION_SYSTEM_PROMPT, format_ids, remediation_user_prompt


def propose_remediations(issues: list[Issue], llm: StructuredLLM) -> list[Remediation]:
    """Ask the LLM for the most likely root cause and the fix steps of every issue.

    Args:
        issues: the classified issues.
        llm: the model client (real or fake).

    Returns:
        One remediation per issue, in the same order as ``issues``. The list
        is empty when there are no issues (the LLM is not called).

    Raises:
        AgentError: the model's answer was invalid twice.
        LLMUnavailableError: no model could be reached.
    """
    if not issues:
        return []
    issue_ids = [issue.id for issue in issues]
    return generate_validated(
        llm,
        system=REMEDIATION_SYSTEM_PROMPT,
        user=remediation_user_prompt(issues),
        schema=RemediationOutput,
        # generate_validated calls this with the model's answer.
        validate=lambda output: _match_to_issues(output, issue_ids),
    )


def _match_to_issues(output: RemediationOutput, issue_ids: list[str]) -> list[Remediation]:
    """Check for exactly one remediation per issue and return them in issue order.

    Raises:
        InvalidOutputError: an issue has no remediation, or a remediation uses
            an unknown issue ID or an ID that was already used. The message is
            sent back to the model as feedback for the retry.
    """
    # How often the model used each issue ID.
    times_used = Counter(remediation.issue_id for remediation in output.remediations)
    problems = {
        "missing issue IDs": [issue_id for issue_id in issue_ids if issue_id not in times_used],
        "unknown issue IDs": [used for used in times_used if used not in issue_ids],
        "issue IDs used more than once": [used for used, times in times_used.items() if times > 1],
    }
    found = [f"{problem}: {format_ids(ids)}" for problem, ids in problems.items() if ids]
    if found:
        raise InvalidOutputError(
            "Return exactly one remediation for every issue ID in the data. "
            f"Problems found: {'; '.join(found)}."
        )

    by_issue_id = {remediation.issue_id: remediation for remediation in output.remediations}
    return [by_issue_id[issue_id] for issue_id in issue_ids]
