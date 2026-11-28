"""The Analyse page: start a run, show the live agent trace and the results.

Streamlit re-runs this module on every click. While a run is in progress the
page keeps the same fixed layout of "slots" (placeholders). Only the content
of the slots changes, so nothing from an earlier view is left on screen:

    notice | title | metrics | intro | trace title | trace | below

A run moves through three states: running (the trace updates live), waiting
for approval (only when critical issues were found) and finished.
"""

import time
from dataclasses import dataclass

import streamlit as st
from streamlit.delta_generator import DeltaGenerator

from opspilot import auth
from opspilot.logging_setup import get_logger, log_event
from opspilot.models import AgentStatus, Role, RunResult
from opspilot.pipeline import RunStatus, new_run_id
from opspilot.replay import load_saved_run
from opspilot.safety import escape_html
from opspilot.samples import SAMPLES, Sample, load_sample_text
from opspilot.ui.approval import render_approval_panel
from opspilot.ui.landing import render_try_it_panel
from opspilot.ui.results import metrics_html, render_result_tabs
from opspilot.ui.session import (
    CurrentRun,
    auth_session,
    current_run,
    get_runner,
    get_settings,
    get_storage,
    pop_notice,
    set_current_run,
)
from opspilot.ui.theme import badge
from opspilot.ui.trace import trace_html

logger = get_logger(__name__)

LLM_NOT_CONFIGURED = "Live analysis is not configured on this server."
RUN_IN_PROGRESS = "An analysis is already running. Please wait for it to finish."
NO_SAVED_RUN = "No saved run is available for this sample."
REPLAY_NOTE = "Replay of a saved run: no AI call was made and nothing was sent or stored."
# How long each step is shown as "running" during a replay.
REPLAY_STEP_SECONDS = 0.35


@dataclass(frozen=True)
class LogSource:
    """A log chosen by the user: a bundled sample or a validated upload."""

    name: str
    text: str
    kind: str  # "sample" or "upload"
    sample: Sample | None = None  # set for bundled samples (they can be replayed)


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


def sample_source(sample: Sample) -> LogSource:
    """Return a bundled sample as a log source."""
    return LogSource(
        name=sample.filename, text=load_sample_text(sample), kind="sample", sample=sample
    )


def start_replay(sample: Sample) -> str | None:
    """Show the saved run of a sample. No LLM call is made and no quota is used.

    Returns:
        None when the replay started, otherwise a friendly message saying why not.
    """
    if is_run_in_progress():
        return RUN_IN_PROGRESS
    saved = load_saved_run(sample)
    if saved is None:
        return NO_SAVED_RUN
    log_event(logger, "replay_started", sample=sample.key)
    set_current_run(
        CurrentRun(
            run_id=saved.run_id, source_name=sample.filename, is_replay=True, replay_source=saved
        )
    )
    return None


def _play_replay(run: CurrentRun, trace_slot: DeltaGenerator) -> None:
    """Show a recorded run step by step. Nothing is computed, sent or stored."""
    saved = run.replay_source
    for row in saved.trace:
        if row.status is AgentStatus.DONE:
            # Show the step as "running" for a moment, like in a live run.
            running = row.model_copy(
                update={"status": AgentStatus.RUNNING, "output_summary": "", "duration_ms": 0}
            )
            run.rows[row.agent] = running
            trace_slot.html(trace_html(run.rows))
            time.sleep(REPLAY_STEP_SECONDS)
        run.rows[row.agent] = row
        trace_slot.html(trace_html(run.rows))
    run.result = saved
    run.history_note = REPLAY_NOTE
    st.rerun()


def save_to_history(result: RunResult) -> str:
    """Store a finished operator run. Returns a short note that tells the user what happened.

    Guest runs are never stored (guests have read-only history), and a storage
    problem never affects the results that are already on screen.
    """
    if result.role is not Role.OPERATOR:
        return "Guest runs are not saved to Past incidents."
    if result.error:
        return "This run did not finish, so it was not saved to Past incidents."
    storage = get_storage()
    if not storage.available:
        return "No database is connected, so this run was not saved to Past incidents."
    if storage.save_incident(result):
        return "Saved to Past incidents."
    return "The database could not be reached, so this run was not saved to Past incidents."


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

    if runner.status(run.run_id) is RunStatus.AWAITING_APPROVAL:
        # The graph is paused at the approval gate: show the form on the next script run.
        run.pending_issue_ids = runner.pending_approval(run.run_id)
        run.preview = runner.result(run.run_id)
        st.rerun()

    result = runner.result(run.run_id)
    run.rows = {row.agent: row for row in result.trace}
    run.result = result
    run.history_note = save_to_history(result)
    runner.forget(run.run_id)
    st.rerun()


def _render_welcome(intro_slot: DeltaGenerator) -> None:
    """Shown before the first run: the short guide and a quick-start button."""
    with intro_slot.container():
        render_try_it_panel()
        reason = live_run_block_reason()
        run_column, replay_column = st.columns(2)
        run_clicked = run_column.button(
            "Run the first sample now",
            type="primary",
            icon=":material/play_arrow:",
            disabled=reason is not None,
            key="quick_start_run",
            width="stretch",
        )
        replay_clicked = replay_column.button(
            "Replay a saved run (instant)",
            icon=":material/replay:",
            key="quick_start_replay",
            width="stretch",
            help="Shows a recorded analysis of the first sample. No AI call, no quota used.",
        )
        if run_clicked or replay_clicked:
            first = SAMPLES[0]
            error = start_live_run(sample_source(first)) if run_clicked else start_replay(first)
            if error is None:
                st.rerun()
            st.error(error)
        if reason is not None:
            st.caption(reason)


def _render_input_notes(result: RunResult) -> None:
    """Tell the user when a large file was only partly analysed."""
    if result.preprocess is not None and result.preprocess.notes:
        st.warning(" ".join(result.preprocess.notes))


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
    shown = None if run is None else (run.result or run.preview)
    metrics_slot.html(metrics_html(shown))
    trace_slot.html(trace_html(run.rows if run else {}))

    if run is None:
        _render_welcome(intro_slot)
        return
    if run.result is not None:  # finished
        with below_slot.container():
            _render_input_notes(run.result)
            if run.result.error:
                st.error(run.result.error)
            render_result_tabs(run.result)
            if run.history_note:
                st.caption(run.history_note)
        return
    if run.preview is not None:  # waiting at the approval gate
        with below_slot.container():
            _render_input_notes(run.preview)
            render_approval_panel(run)
            render_result_tabs(run.preview)
        return
    # Running: clear what an earlier view left in these slots, then run the pipeline.
    intro_slot.empty()
    below_slot.empty()
    if run.is_replay:
        _play_replay(run, trace_slot)  # ends by re-running the script
    else:
        _drive_run(run, metrics_slot, trace_slot)  # ends by re-running the script
