"""Log Classifier Agent: turns grouped log errors into classified issues.

The LLM decides what the issues are: a title, a category, a severity and the
error groups that belong together. Code then adds the facts. Evidence lines,
occurrence counts and timestamps are copied from the pre-processor's groups,
so they are always real and can never be invented by the model.
"""

from datetime import UTC, datetime
from itertools import zip_longest

from opspilot.errors import InvalidOutputError
from opspilot.llm import StructuredLLM, generate_validated
from opspilot.models import (
    SEVERITY_ORDER,
    ClassifierOutput,
    ErrorGroup,
    Issue,
    IssueDraft,
    PreprocessResult,
)
from opspilot.prompts import CLASSIFIER_SYSTEM_PROMPT, classifier_user_prompt, format_ids

# The classifier prompt tells the model the same limit (a test keeps them equal).
MAX_ISSUES = 12
MAX_EVIDENCE_LINES = 5

# How nginx writes timestamps in its access log and in its error log. The
# other log formats the pre-processor understands write ISO 8601 timestamps,
# which ``datetime.fromisoformat`` reads.
_NGINX_TIME_FORMATS = ("%d/%b/%Y:%H:%M:%S %z", "%Y/%m/%d %H:%M:%S")


def classify_issues(preprocess: PreprocessResult, llm: StructuredLLM) -> list[Issue]:
    """Ask the LLM to turn the error groups into issues, then add the facts.

    Args:
        preprocess: the pre-processor's result for one log file.
        llm: the model client (real or fake).

    Returns:
        At most ``MAX_ISSUES`` issues, most severe first, numbered ``ISSUE-1``,
        ``ISSUE-2`` and so on. The list is empty when the log has no error
        groups (the LLM is not called) or when the model finds no real problem.

    Raises:
        AgentError: the model's answer was invalid twice.
        LLMUnavailableError: no model could be reached.
    """
    groups = preprocess.groups
    if not groups:
        return []
    return generate_validated(
        llm,
        system=CLASSIFIER_SYSTEM_PROMPT,
        user=classifier_user_prompt(groups),
        schema=ClassifierOutput,
        # generate_validated calls this with the model's answer.
        validate=lambda output: _build_issues(output, groups),
    )


def _build_issues(output: ClassifierOutput, groups: list[ErrorGroup]) -> list[Issue]:
    """Check the model's answer and turn its drafts into finished issues.

    Raises:
        InvalidOutputError: a draft cites a group ID that does not exist. The
            message is sent back to the model as feedback for the retry.
    """
    known_ids = {group.group_id for group in groups}
    cited_ids = [group_id for draft in output.issues for group_id in draft.group_ids]
    # dict.fromkeys removes repeated IDs and keeps the order.
    unknown_ids = list(dict.fromkeys(cited for cited in cited_ids if cited not in known_ids))
    if unknown_ids:
        raise InvalidOutputError(
            f"These group IDs do not exist: {format_ids(unknown_ids)}. "
            "Cite only group IDs that appear in the data."
        )

    # Most severe first. sorted() keeps the model's order for issues of the same
    # severity. Sorting happens before numbering, so ISSUE-1 is the most severe.
    drafts = sorted(output.issues, key=lambda draft: SEVERITY_ORDER.index(draft.severity))
    return [
        _build_issue(draft, number, groups)
        for number, draft in enumerate(drafts[:MAX_ISSUES], start=1)
    ]


def _build_issue(draft: IssueDraft, number: int, groups: list[ErrorGroup]) -> Issue:
    """Combine one draft with the facts of the error groups it cites."""
    # Taken in the pre-processor's order and once each, so the facts do not
    # depend on how the model ordered or repeated the IDs.
    cited = [group for group in groups if group.group_id in draft.group_ids]
    first_seen, last_seen = _time_span(cited)
    return Issue(
        id=f"ISSUE-{number}",
        title=draft.title,
        category=draft.category,
        severity=draft.severity,
        affected_service=draft.affected_service,
        summary=draft.summary,
        group_ids=[group.group_id for group in cited],
        evidence_lines=_pick_evidence(cited),
        occurrences=sum(group.count for group in cited),
        first_seen=first_seen,
        last_seen=last_seen,
    )


def _pick_evidence(cited: list[ErrorGroup]) -> list[str]:
    """Return up to ``MAX_EVIDENCE_LINES`` different sample lines of the cited groups.

    The groups take turns: the first line of every group, then every second
    line, and so on. This way every group is represented before any group
    gets a second line.
    """
    lines: list[str] = []
    for one_line_per_group in zip_longest(*(group.sample_lines for group in cited)):
        for line in one_line_per_group:
            # zip_longest fills the gaps of groups with fewer lines with None.
            if line is not None and line not in lines:
                lines.append(line)
    return lines[:MAX_EVIDENCE_LINES]


def _time_span(cited: list[ErrorGroup]) -> tuple[str | None, str | None]:
    """Return when the cited groups were first seen and last seen.

    The pre-processor orders groups by importance, not by time, and log
    formats write timestamps in different ways. The timestamps are therefore
    read as moments in time and compared, and the original text of the
    earliest and the latest one is returned. Groups without timestamps are
    skipped. If a timestamp has an unknown format, nothing can be compared,
    so the first and the last timestamp in group order are returned instead.
    """
    first_seen = [group.first_seen for group in cited if group.first_seen]
    last_seen = [group.last_seen for group in cited if group.last_seen]
    moments = {timestamp: _parse_time(timestamp) for timestamp in first_seen + last_seen}
    if None in moments.values():
        return (first_seen[0] if first_seen else None, last_seen[-1] if last_seen else None)
    return (
        min(first_seen, key=moments.get, default=None),
        max(last_seen, key=moments.get, default=None),
    )


def _parse_time(timestamp: str) -> datetime | None:
    """Read a timestamp from a log line, or return None when its format is unknown."""
    try:
        moment = datetime.fromisoformat(timestamp)
    except ValueError:
        moment = _parse_nginx_time(timestamp)
    if moment is not None and moment.tzinfo is None:
        # No time zone was written. UTC is assumed, so that timestamps with and
        # without a time zone can be compared with each other.
        moment = moment.replace(tzinfo=UTC)
    return moment


def _parse_nginx_time(timestamp: str) -> datetime | None:
    """Read a timestamp written in one of nginx's formats, or return None."""
    for time_format in _NGINX_TIME_FORMATS:
        try:
            return datetime.strptime(timestamp, time_format)
        except ValueError:
            continue
    return None
