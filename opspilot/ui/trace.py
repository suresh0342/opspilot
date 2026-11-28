"""The live agent trace: one card per pipeline step, updated while the graph runs."""

from collections.abc import Mapping

from opspilot.models import AgentStatus, AgentTrace
from opspilot.safety import escape_html
from opspilot.state import PIPELINE_STEPS
from opspilot.ui.theme import badge

# Wording and badge colour for each status.
STATUS_LABELS: dict[AgentStatus, tuple[str, str]] = {
    AgentStatus.WAITING: ("waiting", "muted"),
    AgentStatus.RUNNING: ("running", "accent"),
    AgentStatus.AWAITING_APPROVAL: ("needs approval", "warn"),
    AgentStatus.DONE: ("done", "ok"),
    AgentStatus.SKIPPED: ("skipped", "muted"),
    AgentStatus.FAILED: ("failed", "critical"),
}


def format_duration(milliseconds: int) -> str:
    """Return a short, human-friendly duration such as ``840 ms`` or ``3.2 s``."""
    if milliseconds < 1000:
        return f"{milliseconds} ms"
    return f"{milliseconds / 1000:.1f} s"


def _step_html(label: str, uses_llm: bool, description: str, row: AgentTrace) -> str:
    status_text, tone = STATUS_LABELS[row.status]
    chips = badge("LLM", "accent") if uses_llm else badge("code", "muted")
    finished = row.status in (AgentStatus.DONE, AgentStatus.FAILED)
    duration = format_duration(row.duration_ms) if finished else ""
    # A step that has not started shows what it will do instead of an input.
    input_text = row.input_summary or description
    output_html = ""
    if row.output_summary:
        output_html = (
            f'<div class="op-step__io"><span class="op-io">out</span>'
            f"{escape_html(row.output_summary)}</div>"
        )
    return (
        f'<div class="op-step op-step--{row.status.value}">'
        '<div class="op-step__rail"><span class="op-dot"></span></div>'
        '<div class="op-step__body">'
        '<div class="op-step__head">'
        f'<span class="op-step__name">{escape_html(label)}</span>{chips}'
        f"{badge(status_text, tone)}"
        f'<span class="op-step__time">{escape_html(duration)}</span>'
        "</div>"
        f'<div class="op-step__io"><span class="op-io">in</span>{escape_html(input_text)}</div>'
        f"{output_html}"
        "</div></div>"
    )


def trace_html(rows: Mapping[str, AgentTrace]) -> str:
    """Return the whole trace as HTML.

    Args:
        rows: the latest trace row of each step, keyed by step key. Steps
            without a row are shown as "waiting".
    """
    cards = []
    for step in PIPELINE_STEPS:
        row = rows.get(step.key) or AgentTrace(agent=step.key, status=AgentStatus.WAITING)
        cards.append(_step_html(step.label, step.uses_llm, step.description, row))
    return f'<div class="op-trace">{"".join(cards)}</div>'
