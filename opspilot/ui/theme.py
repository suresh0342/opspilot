"""The look of the app: one CSS block and small HTML builders.

Streamlit's own theme (colours, radius) is set in ``.streamlit/config.toml``.
This module adds the custom pieces Streamlit has no widget for: the hero, the
metric cards, badges and cards.

SECURITY: every builder escapes the text it is given with ``escape_html``, so
text that comes from a log file or from the LLM is always shown as text and can
never run as HTML or JavaScript in the browser.
"""

import streamlit as st

from opspilot.models import Severity
from opspilot.safety import escape_html

CSS = """
<style>
:root {
  --op-bg: #0A0E15;
  --op-surface: #111823;
  --op-surface-2: #172132;
  --op-border: #232D3F;
  --op-text: #E6EBF4;
  --op-muted: #8B98AD;
  --op-accent: #2DD4BF;
  --op-accent-2: #7C9CFF;
  --op-critical: #FB5A72;
  --op-high: #FB923C;
  --op-medium: #FACC15;
  --op-low: #60A5FA;
  --op-ok: #34D399;
  --op-warn: #FBBF24;
}

/* Page background: a soft glow behind the top of the page. */
.stApp {
  background:
    radial-gradient(1100px 480px at 12% -8%, rgba(45, 212, 191, 0.09), transparent 60%),
    radial-gradient(900px 420px at 100% -5%, rgba(124, 156, 255, 0.08), transparent 55%),
    var(--op-bg);
}
[data-testid="stHeader"] { background: transparent; }
[data-testid="stMainBlockContainer"] { max-width: 1180px; padding-top: 2.2rem; }
h1, h2, h3 { letter-spacing: -0.015em; }

/* Buttons */
.stButton > button, .stDownloadButton > button, .stFormSubmitButton > button {
  border-radius: 10px;
  font-weight: 600;
  transition: transform 0.08s ease, box-shadow 0.15s ease, border-color 0.15s ease;
}
.stButton > button:hover, .stFormSubmitButton > button:hover { transform: translateY(-1px); }
.stButton > button[kind="primary"], .stFormSubmitButton > button[kind="primaryFormSubmit"] {
  background: linear-gradient(135deg, #2DD4BF 0%, #22B8D6 100%);
  color: #04211E;
  border: 0;
  box-shadow: 0 6px 18px rgba(45, 212, 191, 0.22);
}

/* Tabs as pills */
.stTabs [data-baseweb="tab-list"] {
  gap: 6px;
  background: var(--op-surface);
  border: 1px solid var(--op-border);
  border-radius: 12px;
  padding: 5px;
}
.stTabs [data-baseweb="tab"] { border-radius: 8px; padding: 6px 14px; height: auto; }
.stTabs [aria-selected="true"] { background: var(--op-surface-2); }
.stTabs [data-baseweb="tab-highlight"], .stTabs [data-baseweb="tab-border"] { display: none; }

/* Bordered containers become cards */
[data-testid="stVerticalBlockBorderWrapper"] { background: rgba(17, 24, 35, 0.72); }

/* ---- Custom components ------------------------------------------------ */
.op-hero { padding: 0.4rem 0 1.2rem 0; }
.op-brand { display: flex; align-items: center; gap: 12px; }
.op-logo {
  width: 42px; height: 42px; border-radius: 12px; flex: none;
  background: linear-gradient(135deg, #2DD4BF 0%, #7C9CFF 100%);
  display: grid; place-items: center;
  color: #06121A; font-weight: 800; font-size: 1.15rem;
  box-shadow: 0 8px 24px rgba(45, 212, 191, 0.25);
}
.op-brand-name { font-size: 1.25rem; font-weight: 700; color: var(--op-text); }
.op-hero h1 {
  font-size: clamp(2rem, 4.6vw, 3.1rem); line-height: 1.08; margin: 1.1rem 0 0.6rem 0;
  font-weight: 800; padding: 0;
}
.op-hero h1 span {
  background: linear-gradient(90deg, #2DD4BF, #7C9CFF);
  -webkit-background-clip: text; background-clip: text; color: transparent;
}
.op-hero p { color: var(--op-muted); font-size: 1.08rem; max-width: 46rem; margin: 0; }

.op-chips { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 1rem; }
.op-chip {
  font-size: 0.78rem; padding: 4px 10px; border-radius: 999px;
  border: 1px solid var(--op-border); color: var(--op-muted); background: rgba(255, 255, 255, 0.02);
}

.op-badge {
  display: inline-block; font-size: 0.68rem; font-weight: 700; letter-spacing: 0.06em;
  text-transform: uppercase; padding: 3px 9px; border-radius: 999px; white-space: nowrap;
  border: 1px solid transparent; vertical-align: middle;
}
.op-badge--critical { color: var(--op-critical); background: rgba(251, 90, 114, 0.12);
  border-color: rgba(251, 90, 114, 0.35); }
.op-badge--high { color: var(--op-high); background: rgba(251, 146, 60, 0.12);
  border-color: rgba(251, 146, 60, 0.35); }
.op-badge--medium { color: var(--op-medium); background: rgba(250, 204, 21, 0.10);
  border-color: rgba(250, 204, 21, 0.30); }
.op-badge--low { color: var(--op-low); background: rgba(96, 165, 250, 0.12);
  border-color: rgba(96, 165, 250, 0.35); }
.op-badge--ok { color: var(--op-ok); background: rgba(52, 211, 153, 0.12);
  border-color: rgba(52, 211, 153, 0.35); }
.op-badge--warn { color: var(--op-warn); background: rgba(251, 191, 36, 0.12);
  border-color: rgba(251, 191, 36, 0.35); }
.op-badge--muted { color: var(--op-muted); background: rgba(139, 152, 173, 0.10);
  border-color: rgba(139, 152, 173, 0.28); }
.op-badge--accent { color: var(--op-accent); background: rgba(45, 212, 191, 0.10);
  border-color: rgba(45, 212, 191, 0.32); }

/* The wrapper is a "container": the grid below reacts to its width, not the window's. */
.op-metrics-wrap, .op-steps-wrap { container-type: inline-size; }
.op-metrics {
  display: grid; gap: 12px; margin: 0.2rem 0 0.4rem 0; grid-template-columns: repeat(4, 1fr);
}
@container (max-width: 700px) { .op-metrics { grid-template-columns: repeat(2, 1fr); } }
.op-metric {
  background: linear-gradient(180deg, rgba(255, 255, 255, 0.035), rgba(255, 255, 255, 0.01));
  border: 1px solid var(--op-border); border-radius: 14px; padding: 14px 16px;
}
.op-metric__label { color: var(--op-muted); font-size: 0.74rem; letter-spacing: 0.07em;
  text-transform: uppercase; font-weight: 600; }
.op-metric__value { font-size: 1.85rem; font-weight: 750; line-height: 1.2; margin-top: 2px;
  font-variant-numeric: tabular-nums; }
.op-metric__hint { color: var(--op-muted); font-size: 0.78rem; }
.op-metric--critical .op-metric__value { color: var(--op-critical); }

.op-card {
  background: linear-gradient(180deg, rgba(255, 255, 255, 0.035), rgba(255, 255, 255, 0.01));
  border: 1px solid var(--op-border); border-radius: 14px; padding: 16px 18px;
}
.op-card h4 { margin: 0 0 4px 0; padding: 0; font-size: 1.02rem; }
.op-card p { margin: 0; color: var(--op-muted); font-size: 0.92rem; }

.op-steps { display: grid; gap: 12px; grid-template-columns: repeat(3, 1fr); }
@container (max-width: 640px) { .op-steps { grid-template-columns: 1fr; } }
.op-steps .op-card { display: flex; gap: 12px; align-items: flex-start; }
.op-num {
  flex: none; width: 28px; height: 28px; border-radius: 9px; display: grid; place-items: center;
  font-weight: 800; font-size: 0.9rem; color: #04211E;
  background: linear-gradient(135deg, #2DD4BF, #22B8D6);
}

.op-section-title { display: flex; align-items: center; gap: 10px; margin: 1.1rem 0 0.5rem 0;
  font-weight: 700; font-size: 1.05rem; }
.op-muted { color: var(--op-muted); }
.op-page-title { font-size: 1.5rem; margin-top: 0; }
.op-page-subtitle { margin-bottom: 0.6rem; }
.op-role {
  border: 1px solid var(--op-border); border-radius: 12px; padding: 10px 12px;
  background: rgba(255, 255, 255, 0.02); font-size: 0.86rem; color: var(--op-muted);
}
.op-role strong { color: var(--op-text); }
.op-status {
  display: flex; flex-wrap: wrap; gap: 6px 14px; margin: 0.2rem 0 0.1rem 0;
  font-size: 0.8rem; color: var(--op-muted);
}

/* ---- Live agent trace: a vertical timeline, one card per pipeline step ---- */
.op-step { display: grid; grid-template-columns: 22px 1fr; gap: 12px; padding-bottom: 10px; }
.op-step__rail { position: relative; display: flex; justify-content: center; }
.op-step__rail::after {
  content: ""; position: absolute; top: 24px; bottom: -12px; width: 2px;
  background: var(--op-border);
}
.op-step:last-child .op-step__rail::after { display: none; }
.op-dot {
  width: 14px; height: 14px; border-radius: 50%; margin-top: 8px; z-index: 1;
  border: 2px solid #3A4860; background: var(--op-bg);
}
.op-step--running .op-dot {
  border-color: var(--op-accent); background: var(--op-accent); animation: op-pulse 1.4s infinite;
}
.op-step--awaiting_approval .op-dot {
  border-color: var(--op-warn); background: var(--op-warn); animation: op-pulse-warn 1.4s infinite;
}
.op-step--done .op-dot { border-color: var(--op-ok); background: var(--op-ok); }
.op-step--failed .op-dot { border-color: var(--op-critical); background: var(--op-critical); }
.op-step--skipped .op-dot { border-style: dashed; }
@keyframes op-pulse {
  0% { box-shadow: 0 0 0 0 rgba(45, 212, 191, 0.55); }
  70% { box-shadow: 0 0 0 9px rgba(45, 212, 191, 0); }
  100% { box-shadow: 0 0 0 0 rgba(45, 212, 191, 0); }
}
@keyframes op-pulse-warn {
  0% { box-shadow: 0 0 0 0 rgba(251, 191, 36, 0.55); }
  70% { box-shadow: 0 0 0 9px rgba(251, 191, 36, 0); }
  100% { box-shadow: 0 0 0 0 rgba(251, 191, 36, 0); }
}
.op-step__body {
  border: 1px solid var(--op-border); border-radius: 12px; padding: 9px 14px;
  background: rgba(17, 24, 35, 0.72);
}
.op-step--running .op-step__body { border-color: rgba(45, 212, 191, 0.5); }
.op-step--awaiting_approval .op-step__body { border-color: rgba(251, 191, 36, 0.5); }
.op-step--failed .op-step__body { border-color: rgba(251, 90, 114, 0.5); }
.op-step--waiting .op-step__body, .op-step--skipped .op-step__body { opacity: 0.6; }
.op-step__head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.op-step__name { font-weight: 650; }
.op-step__time {
  margin-left: auto; color: var(--op-muted); font-size: 0.8rem; font-variant-numeric: tabular-nums;
}
.op-step__io {
  color: var(--op-muted); font-size: 0.86rem; margin-top: 3px; overflow-wrap: anywhere;
}
.op-io {
  display: inline-block; min-width: 2.4rem; font-size: 0.64rem; font-weight: 700;
  letter-spacing: 0.08em; text-transform: uppercase; color: #5F6E86;
}

/* ---- Text blocks built from escaped text ---- */
.op-text { margin: 0.15rem 0 0.5rem 0; overflow-wrap: anywhere; }
.op-label {
  font-size: 0.7rem; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase;
  color: #6B7B93; margin-top: 0.6rem;
}
.op-title { font-weight: 650; font-size: 1.04rem; overflow-wrap: anywhere; }
.op-list { margin: 0.2rem 0 0.4rem 1.1rem; padding: 0; }
.op-list li { margin: 0.2rem 0; overflow-wrap: anywhere; }
.op-plain-list { list-style: none; margin-left: 0; }
.op-plain-list li { margin: 0.55rem 0; }
.op-small { font-size: 0.86rem; }
.op-bar {
  height: 6px; border-radius: 999px; background: #1C2636; overflow: hidden; margin-top: 6px;
}
.op-bar > span { display: block; height: 100%; border-radius: 999px;
  background: linear-gradient(90deg, #2DD4BF, #7C9CFF); }

@media (max-width: 640px) {
  [data-testid="stMainBlockContainer"] { padding-left: 1rem; padding-right: 1rem; }
  .op-metric__value { font-size: 1.5rem; }
}
</style>
"""

# Which badge colour goes with which severity.
SEVERITY_TONES: dict[Severity, str] = {
    Severity.CRITICAL: "critical",
    Severity.HIGH: "high",
    Severity.MEDIUM: "medium",
    Severity.LOW: "low",
}


def inject_css() -> None:
    """Add the app's CSS to the page. Call once at the top of every script run."""
    st.html(CSS)


def badge(text: str, tone: str = "muted") -> str:
    """Return a small pill. ``tone`` is one of the ``op-badge--*`` CSS classes."""
    return f'<span class="op-badge op-badge--{escape_html(tone)}">{escape_html(text)}</span>'


def severity_badge(severity: Severity) -> str:
    """Return the coloured pill for a severity."""
    return badge(severity.value, SEVERITY_TONES[severity])


def mode_badge(*, dry_run: bool) -> str:
    """Return the "dry run" or "sent" pill used for Slack and JIRA results."""
    return badge("dry run", "warn") if dry_run else badge("sent", "ok")


def brand_html() -> str:
    """Return the logo mark and product name."""
    return (
        '<div class="op-brand"><div class="op-logo">OP</div>'
        '<div class="op-brand-name">OpsPilot</div></div>'
    )


def metric_cards_html(metrics: list[tuple[str, str, str]], *, critical_index: int = -1) -> str:
    """Return a responsive row of metric cards.

    Args:
        metrics: ``(label, value, hint)`` for each card.
        critical_index: position of the card to highlight in red, or -1 for none.
    """
    cards = []
    for index, (label, value, hint) in enumerate(metrics):
        extra = " op-metric--critical" if index == critical_index else ""
        cards.append(
            f'<div class="op-metric{extra}">'
            f'<div class="op-metric__label">{escape_html(label)}</div>'
            f'<div class="op-metric__value">{escape_html(value)}</div>'
            f'<div class="op-metric__hint">{escape_html(hint)}</div>'
            "</div>"
        )
    return f'<div class="op-metrics-wrap"><div class="op-metrics">{"".join(cards)}</div></div>'


def numbered_steps_html(steps: list[tuple[str, str]]) -> str:
    """Return numbered cards, used by the "Try it in 30 seconds" panel."""
    cards = []
    for number, (title, text) in enumerate(steps, start=1):
        cards.append(
            f'<div class="op-card"><div class="op-num">{number}</div>'
            f"<div><h4>{escape_html(title)}</h4><p>{escape_html(text)}</p></div></div>"
        )
    return f'<div class="op-steps-wrap"><div class="op-steps">{"".join(cards)}</div></div>'
