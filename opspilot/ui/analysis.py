"""The Analyse page: start a run, show the live agent trace and the results.

Streamlit re-runs this module on every click. While a run is in progress the
page keeps the same fixed layout of "slots" (placeholders). Only the content
of the slots changes, so nothing from an earlier view is left on screen:

    notice | title | metrics | intro | trace title | trace | below
"""

from dataclasses import dataclass

import streamlit as st
from streamlit.delta_generator import DeltaGenerator

from opspilot import auth
from opspilot.logging_setup import get_logger, log_event
from opspilot.models import AgentStatus, Role
from opspilot.pipeline import new_run_id
from opspilot.safety import escape_html
from opspilot.samples import SAMPLES, load_sample_text
from opspilot.ui.landing import render_try_it_panel
from opspilot.ui.results import metrics_html, render_result_tabs
from opspilot.ui.session import (
    CurrentRun,
    auth_session,
    current_run,
    get_runner,
    get_settings,
    pop_notice,
    set_current_run,
)
from opspilot.ui.theme import badge
from opspilot.ui.trace import trace_html

logger = get_logger(__name__)

LLM_NOT_CONFIGURED = "Live analysis is not configured on this server."
RUN_IN_PROGRESS = "An analysis is already running. Please wait for it to finish."


@dataclass(frozen=True)
class LogSource:
    """A log chosen by the user: a bundled sample or a validated upload."""

    name: str
    text: str
    kind: str  # "sample" or "upload"


def is_run_in_progress() -> bool:
    """Return True while the current run has not finished."""
    run = current_run()
    return run is not None and run.result is None


def live_run_block_reason() -> str | None:
    """Return why a live run cannot start right now, or None when it can.

    This is the single place that decides it. It is used to disable the Run
    buttons and, again, inside ``start_live_run`` when a button is clicked, so
    the guest limit does not depend on the button being disabled.
    """
    session = auth_session()
    if is_run_in_progress():
        return RUN_IN_PROGRESS
    if not get_settings().llm_configured:
        return LLM_NOT_CONFIGURED
    if not auth.can_start_live_run(session):
        return (
            f"You have used all {auth.GUEST_MAX_LIVE_RUNS} live analyses of this guest session. "
            "Sign in as operator for unlimited runs."
        )
    return None


def start_live_run(source: LogSource) -> str | None:
    """Start a live analysis of ``source``.

    Returns:
        None when the run started, otherwise a friendly message saying why not.
    """
    reason = live_run_block_reason()
    if reason is not None:
        return reason
    session = auth_session()
    runner = get_runner()
    run_id = new_run_id()
    runner.begin(
        run_id,
        raw_log=source.text,
        source_name=source.name,
        source_kind=source.kind,
        role=session.role or Role.GUEST,
    )
    # Count the run when it starts, so the guest limit cannot be dodged by
    # interrupting runs before they finish.
    auth.record_live_run(session)
    log_event(logger, "live_run_started", run_id=run_id, runs_used=session.live_runs_used)
    set_current_run(CurrentRun(run_id=run_id, source_name=source.name))
    return None


def first_sample_source() -> LogSource:
    """Return the first bundled sample as a log source (used by the quick-start button)."""
    sample = SAMPLES[0]
    return LogSource(name=sample.filename, text=load_sample_text(sample), kind="sample")


def _drive_run(run: CurrentRun, metrics_slot: DeltaGenerator, trace_slot: DeltaGenerator) -> None:
    """Advance the run and redraw the trace after every progress event.

    If the visitor clicks something while this loop is running, Streamlit stops
    the script. That is fine: the next script run calls this function again and
    the runner continues from the last finished step.
    """
    runner = get_runner()
    for row in runner.advance(run.run_id):
        run.rows[row.agent] = row
        trace_slot.html(trace_html(run.rows))
        if row.status is AgentStatus.DONE:
            # Fill in the top metrics as soon as the numbers exist.
            metrics_slot.html(metrics_html(runner.result(run.run_id)))
    result = runner.result(run.run_id)
    run.rows = {row.agent: row for row in result.trace}
    run.result = result
    runner.forget(run.run_id)
    st.rerun()


def _render_welcome(intro_slot: DeltaGenerator) -> None:
    """Shown before the first run: the short guide and a quick-start button."""
    with intro_slot.container():
        render_try_it_panel()
        reason = live_run_block_reason()
        if st.button(
            "Run the first sample now",
            type="primary",
            icon=":material/play_arrow:",
            disabled=reason is not None,
            key="quick_start_run",
        ):
            error = start_live_run(first_sample_source())
            if error is None:
                st.rerun()
            st.error(error)
        if reason is not None:
            st.caption(reason)


def _header_html(run: CurrentRun | None) -> str:
    subtitle = "Pick a sample or upload a log in the side panel, then press Run."
    if run is not None:
        replay_badge = badge("replay", "accent") if run.is_replay else ""
        subtitle = f"{escape_html(run.source_name)} {replay_badge}"
    return (
        '<div class="op-section-title op-page-title">Incident analysis</div>'
        f'<div class="op-muted op-page-subtitle">{subtitle}</div>'
    )


def render_analysis_page() -> None:
    """Draw the Analyse page."""
    run = current_run()

    # The fixed layout: every script run creates exactly these slots, in this order.
    notice_slot = st.empty()
    st.html(_header_html(run))
    metrics_slot = st.empty()
    intro_slot = st.empty()
    trace_title = "The agent pipeline" if run is None else "Live agent trace"
    st.html(f'<div class="op-section-title">{trace_title}</div>')
    trace_slot = st.empty()
    below_slot = st.empty()

    notice = pop_notice()
    if notice:
        notice_slot.info(notice)
    metrics_slot.html(metrics_html(run.result if run else None))
    trace_slot.html(trace_html(run.rows if run else {}))

    if run is None:
        _render_welcome(intro_slot)
        return
    if run.result is None:
        # Clear what an earlier view left in these slots, then run the pipeline.
        intro_slot.empty()
        below_slot.empty()
        _drive_run(run, metrics_slot, trace_slot)  # ends by re-running the script
        return
    with below_slot.container():
        if run.result.error:
            st.error(run.result.error)
        render_result_tabs(run.result)
