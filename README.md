# OpsPilot

OpsPilot analyses an operations log file with a pipeline of AI agents. You upload a log, or pick
one of three bundled sample logs, and get a list of classified issues, a proposed fix for each
issue, a runbook, a Slack summary and JIRA tickets for the critical issues. A person approves the
critical issues before any ticket is created.

It was built for a 24-hour hackathon with Python 3.12, LangGraph, Pydantic, Streamlit and
SQLAlchemy (Postgres).

## Live app

Live URL: <https://opspilot-mddmwhdgk4msyvsecfapplz.streamlit.app>

To try it, click **Continue as guest** and then **Run the first sample now**.
**Replay a saved run (instant)** shows a recorded run without any LLM call.

### Screenshots

The screenshots show a guest session that analyses the bundled sample `integration_platform.log`.

![Landing screen](docs/screenshots/landing.jpg)

![Live agent trace](docs/screenshots/live-trace.jpg)

![Approval gate and results](docs/screenshots/approval-gate.jpg)

![Remediation tab](docs/screenshots/remediation.jpg)

## Features

- Analyse an uploaded `.log` or `.txt` file, or one of three bundled, synthetic sample logs.
- A seven-step LangGraph pipeline: a pre-processor in plain Python, three LLM agents, a human
  approval gate, and two steps of plain code for JIRA and Slack.
- Sensitive values are masked first. Email addresses, IP addresses, card numbers, passwords, keys
  and tokens become placeholders such as `[IP-1]` and `[SECRET]` before the log reaches the LLM,
  Slack, JIRA or the database.
- Live agent trace: every step shows its status, a one-line input and output summary and its time.
- Issues with a category, a severity, the affected service and evidence lines copied from the log.
- For each issue: a root cause hypothesis, ordered fix steps, a rationale and a confidence value.
- One runbook as a markdown checklist, with a download button.
- Critical issues become JIRA tickets only after a person approves them.
- The exact Slack and JIRA payloads are always shown. When a real call is not allowed or not
  configured, the result is a dry run: nothing is sent.
- Two roles: guest (one click, everything is a dry run) and operator (password sign-in, real
  Slack posts and JIRA tickets).
- "Replay saved run": a recorded run of each sample that needs no LLM call.
- "Past incidents": stored operator runs with pagination, a severity filter and sorting.
- An audit log of sign-ins, approvals, Slack posts and created tickets.
- A fallback model for failed LLM calls, a command-line runner (`run_cli.py`) and a setup checker
  (`check_setup.py`).

## Architecture

```mermaid
flowchart TD
    logfile["Log file: upload or bundled sample"] --> s0["Step 0: Pre-processor (plain Python)"]
    s0 --> s1["Step 1: Log Classifier Agent (LLM)"]
    s1 --> s2["Step 2: Remediation Agent (LLM)"]
    s2 --> s3["Step 3: Cookbook Agent (LLM)"]
    s3 --> gate{"Any critical issue?"}
    gate -->|"yes"| s4["Step 4: Human approval gate (the run pauses)"]
    s4 --> s5["Step 5: JIRA Agent (code)"]
    s5 --> s6["Step 6: Notification Agent (code)"]
    gate -->|"no"| s6
    s6 --> results["Issues, fixes, runbook, Slack message, JIRA tickets"]
```

Steps 1 to 3 call the LLM. Steps 0, 5 and 6 are plain code. Steps 4 and 5 only run when at least
one issue is critical. If a step fails, the remaining steps are skipped, the run ends with a
friendly message and the results produced so far stay on screen. A file that OpsPilot cannot
read is never reported as healthy: the run stops and says why.

More diagrams and the internals are in [ARCHITECTURE.md](ARCHITECTURE.md).

## Setup

### Prerequisites

- Python 3.12 (the version used by CI, the Dockerfile and the pinned requirements).
- Optional: an OpenRouter API key (live analysis), a Slack incoming webhook, a Jira Cloud site
  with an API token, and a Postgres database (the project uses Neon).

### Install

Run these commands in the project folder:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

`requirements-dev.txt` also installs the test and lint tools. `requirements.txt` is enough to run
the app. If `python --version` does not print 3.12, use a 3.12 interpreter for the first command,
for example `python3.12 -m venv .venv`. On Windows, activate with `.venv\Scripts\activate`.

### Configure

```bash
cp .env.example .env                  # then open .env and fill in the values you have
python make_password_hash.py          # asks for a password twice, prints the hash line for .env
python -m opspilot.storage.migrate    # creates the tables incidents, issues and audit_log
```

Every value is optional: without it, the matching feature runs as a dry run or is switched off,
and the app still starts. The second command is only needed for operator sign-in. The third one
needs `DATABASE_URL`. Git ignores `.env`. Never commit it. On Streamlit Community Cloud the same
names go into the app's Secrets (see [DEPLOYMENT.md](DEPLOYMENT.md)).

| Variable | What it is for | When it is empty |
|----------|----------------|------------------|
| `OPENROUTER_API_KEY` | OpenRouter API key for the LLM calls (secret) | No live analysis. "Replay saved run" still works. |
| `OPENROUTER_MODEL` | Primary model, written as `provider/model-name`. This project uses `anthropic/claude-haiku-5.5`. | No live analysis. The key and the model are both needed. |
| `OPENROUTER_FALLBACK_MODEL` | Model that is tried when a call to the primary model fails. This project uses `openai/gpt-6-luna`. | No fallback. Only the primary model is tried. |
| `SLACK_WEBHOOK_URL` | Slack incoming webhook. It starts with `https://hooks.slack.com/` (secret). | Slack messages are always a dry run. |
| `SLACK_CHANNEL_NAME` | Channel name shown in the UI and in the audit log, for example `#<your-channel>`. Display only: the webhook decides where a message goes. | No channel name is shown. |
| `JIRA_BASE_URL` | Address of your Jira Cloud site: `https://<your-site>.atlassian.net` | JIRA tickets are always a dry run. All four JIRA values are needed. |
| `JIRA_EMAIL` | Email address of the Atlassian account that owns the API token | Same as `JIRA_BASE_URL`. |
| `JIRA_API_TOKEN` | Atlassian API token (secret) | Same as `JIRA_BASE_URL`. |
| `JIRA_PROJECT_KEY` | Key of the JIRA project that gets the tickets, such as `OPS` | Same as `JIRA_BASE_URL`. |
| `OPERATOR_USERNAME` | Username of the one operator account | No operator sign-in: the app is guest-only. The username and the hash are both needed. |
| `OPERATOR_PASSWORD_HASH` | argon2id hash of the operator password, made with `make_password_hash.py` (secret) | Same as `OPERATOR_USERNAME`. |
| `DATABASE_URL` | Postgres URL such as `postgresql://user:password@host/dbname` (secret) | No history and no audit log. Analysis works fully, and the app says that results are not stored. |

A value with a wrong format is ignored: only its own feature is off. `check_setup.py` reports it.

## How to run

With the virtual environment active, in the project folder:

```bash
streamlit run app.py                        # the app, at http://localhost:8501
python run_cli.py                           # command line: analyses the first sample
python run_cli.py samples/kubernetes_nginx.log
python check_setup.py                       # tests OpenRouter, Slack, JIRA and the database
pytest                                      # tests
ruff check .                                # lint
ruff format --check .                       # formatting check
pip-audit -r requirements.txt --no-deps     # known vulnerabilities in the pinned packages
python scripts/secret_scan.py               # secrets in the working tree and the git history
python scripts/generate_saved_runs.py       # re-records the saved runs (three real LLM analyses)
```

- **Command line.** `run_cli.py` always runs as guest: Slack and JIRA are dry runs and nothing is
  stored. It makes real LLM calls, so the OpenRouter key and model must be set.
  `--runbook-out FILE` also saves the runbook. `--reject-all` rejects the critical issues at the
  approval gate. Without it they are all approved, as a dry run.
- **Setup check.** `check_setup.py` prints one PASS or FAIL line per service and never prints a
  secret. A service that is not configured counts as FAIL. By default it sends nothing visible:
  each model gets one tiny request, and Slack gets an empty message that a live webhook rejects
  without posting. `python check_setup.py --live` also posts one Slack test message and creates
  one JIRA test ticket with the label `opspilot-test`.
- **Tests.** There are about 1,100 tests. They are fully offline: `tests/conftest.py` blocks
  every network connection and hides the real `.env` and environment variables from the tests.
- **CI.** `.github/workflows/ci.yml` runs the lint, the formatting check, the tests, `pip-audit`
  and the secret scan on every push to `main` and on every pull request. Status on 2026-11-28:
  lint and formatting were clean, all tests passed, and `pip-audit` reported no known
  vulnerabilities for the pinned requirements.
- **Docker.** The `Dockerfile` is a second deployment option. The image has not been built or
  tested yet. See [DEPLOYMENT.md](DEPLOYMENT.md).

## How the agents work

**Step 0: Pre-processor** (`opspilot/preprocessor.py`, no LLM). It first replaces sensitive values
(email addresses, IP addresses, card numbers, passwords, keys and tokens) by placeholders such as
`[IP-1]` and `[SECRET]`. That code is in `opspilot/masking.py`. Then it parses every line with
regular expressions. It knows Mule/log4j lines, two generic "time, level, [service], message" layouts,
Kubernetes events, kubelet lines and nginx access and error logs. A line in any other format gets
its level from a level field (`"level":"error"` in JSON logs, `level=warn` in key=value logs) or
from error words such as `error`, `failed` or `panic`. Warning, error and fatal lines are grouped
by signature: the message with numbers, IDs and addresses replaced by placeholders. Each group
keeps a count, the first and last timestamp and up to three sample lines. At most 20,000 lines
are analysed, and at most 40 groups are sent to the LLM. When most lines of a file are in an
unknown format, the results carry a warning. When nothing at all is found in such a file, the run
stops with an explanation, because "no issues" would only be a guess.

**Step 1: Log Classifier Agent** (`opspilot/agents/classifier.py`, LLM). It receives the error
groups: ID, level, service, count, timestamps and sample lines. It returns a list of issues, each
with a title, one of 11 categories, one of 4 severities, the affected service, a summary and the
IDs of the groups that prove it. Code rejects an answer that cites an unknown group ID. Code then
sorts the issues by severity, keeps at most 12, names them `ISSUE-1`, `ISSUE-2` and so on, and
copies the evidence lines, counts and timestamps from the groups. The LLM never writes evidence.

**Step 2: Remediation Agent** (`opspilot/agents/remediation.py`, LLM). It receives all issues with
their evidence in one call. It returns, for each issue, a root cause hypothesis, fix steps, a
rationale and a confidence from 0.0 to 1.0. Code rejects the answer unless every issue has
exactly one remediation.

**Step 3: Cookbook Agent** (`opspilot/agents/cookbook.py`, LLM). It receives the issues and the
remediations. It returns a title, an overview and sections with steps, as structured data. Code
builds the markdown checklist around that text. Every piece of LLM text first passes one
sanitiser, so it cannot become a link, an image or HTML.

**Step 4: Human approval gate** (`_approval_node` in `opspilot/graph.py`). It runs only when at
least one issue is critical. LangGraph's `interrupt` pauses the run, and the UI shows one
checkbox per critical issue. Only critical issues of this run can be approved. Everything else
counts as rejected. An operator's decision is written to the audit log.

**Step 5: JIRA Agent** (`opspilot/agents/jira_agent.py`, no LLM). It creates one ticket for each
approved critical issue through the Jira Cloud REST API. The ticket is real only for an operator
with JIRA configured. In every other case the result is a dry run: the exact payload and a note
that says why nothing was sent.

**Step 6: Notification Agent** (`opspilot/agents/notifier.py`, no LLM). It builds a Slack message
with the counts per severity, every issue with the first step of its fix, and the tickets, and
posts it to the webhook.
The post is real only for an operator with Slack configured. A failed run sends no message.

**Validation and fallback** (`opspilot/llm.py`). The LLM is reached through OpenRouter's
OpenAI-compatible API with `ChatOpenAI` from `langchain-openai`. Each LLM agent sends the Pydantic
model of its answer as a strict JSON schema, so the provider enforces the shape. The answer is
then validated with Pydantic and with the agent's own checks. An invalid answer is asked for once
more, with the broken rule as feedback. If a call to the primary model fails or times out (45
seconds per request), the same request goes to the fallback model. If the second answer is still
invalid, or if no model answers, the step fails with a friendly message. A full analysis of a
sample takes about 15 to 25 seconds.

## Roles and limits

| | Guest | Operator |
|---|-------|----------|
| How to enter | One click, no account | Username and password |
| Live analyses | 3 per session, and 40 per hour for all guests together | No limit |
| Replay saved run | Yes, not counted | Yes |
| Upload size (`.log` or `.txt`, UTF-8) | 1 MB | 5 MB |
| Slack message | Always a dry run | Real post, if Slack is configured |
| JIRA tickets | Always a dry run | Real tickets after approval, if JIRA is configured |
| Approval gate | Can try it; the result is a dry run | Approves or rejects real tickets |
| Past incidents | Can read; guest runs are not stored | Finished runs are stored |
| Audit log entries | None | Sign-in, approval, Slack post, ticket |
| Idle timeout | None | 30 minutes |

Five failed operator sign-ins lock the sign-in form of that browser session for 5 minutes. The
roles are enforced inside the functions that call Slack and JIRA (`post_to_slack` and
`create_ticket`), not only in the UI.

## Security in brief

- Secrets come from environment variables, a git-ignored `.env` file or Streamlit secrets. They
  are never logged, and every log line passes a filter that masks secrets.
- Sensitive values in an uploaded log are masked before anything else (`opspilot/masking.py`). The
  LLM, Slack, JIRA and the database only get the masked text, and the page shows how many values
  were masked.
- Log content is untrusted. It enters a prompt only as JSON inside a marked data block
  (`wrap_untrusted`), and every system prompt ends with the same security rules.
- The LLM has no tools. It cannot decide whether, where or what to send. Plain code calls Slack
  and JIRA with validated data, and a ticket needs a person's approval.
- LLM output is validated (strict JSON schema, Pydantic), cleaned of invisible characters and
  escaped for each place where it is shown: HTML, markdown, Slack and JIRA.
- The operator password exists only as an argon2id hash, and a hash that is too weak is refused.
  Sign-in has a lockout, an idle timeout and one error message for a wrong username and a wrong
  password.
- While JIRA tickets are created and the Slack message is posted, the page is not redrawn. A
  click at that moment therefore cannot stop a step half-way and make it send twice.
- Uploads are checked on the server: file extension, size, valid UTF-8, no binary data. File
  names are cleaned before they are shown or stored.
- Calls to Slack and JIRA use https only, a timeout, no redirects and at most one retry. Database
  queries use bound parameters. Raw log content is not stored.
- All dependencies are pinned. CI runs `pip-audit` and a secret scan of the working tree and the
  git history. The GitHub Actions are pinned to commit SHAs.

Details and known limits are in [SECURITY.md](SECURITY.md).

## Design decisions

The most important ones are below. The full list is in [DECISIONS.md](DECISIONS.md).

1. **The graph state is plain JSON data.** Each step validates it into Pydantic models. LangGraph
   saves the state while a run waits for approval, and plain data can always be restored.
2. **The LLM never writes evidence.** It cites error-group IDs. Code copies the evidence lines,
   counts and timestamps from the pre-processor, so evidence is always real log content.
3. **Code builds the runbook layout.** The Cookbook Agent returns structured sections, and all
   LLM text passes one sanitiser before it becomes markdown.
4. **The JIRA Agent and the Notification Agent are plain code, not LLM calls.** The LLM cannot be
   tricked into sending something, and these steps are fast and free.
5. **A failing step never raises.** It stores a friendly message and later steps skip
   themselves. The user keeps the partial results.
6. **Roles are enforced where the call is made.** Guests can walk through the approval gate, but
   the Slack and JIRA functions only ever give them dry-run payloads.
7. **Strict JSON schema output, and a fallback in our own code.** The provider enforces the
   schema. A client-side fallback also covers client timeouts, and the logs show which model
   answered.
8. **Input is bounded.** At most 20,000 lines are analysed and at most 40 error groups are sent
   to the LLM, so cost and request size stay predictable.

## Limitations

- Sign-in state and run state live in server memory, tied to the Streamlit browser session. A
  page reload signs you out and drops a run that is in progress. So does a server restart, and so
  does an update of the app: open sessions then start again with a short notice.
- The guest limit of 3 runs and the sign-in lockout are counted per browser session, and a new
  session starts from zero. The budget of 40 live guest runs per hour is shared by all guests and
  caps the LLM cost, but it is kept in memory and starts again when the server restarts.
- There is one operator account, no registration and no password reset. To change the password,
  make a new hash and update the setting.
- A retried POST can in rare cases create a duplicate JIRA ticket or Slack message. This happens
  if the first request succeeded but its answer was lost.
- LLM answers vary between runs. The same log can give a different number of issues, different
  wording or a different severity.
- Sample lines from the uploaded log are sent to the LLM provider through OpenRouter, after
  masking. The masking finds values by their shape. A person's name, a host name or a secret in
  the middle of a sentence is not masked, so do not upload real production logs to the public
  demo.
- Guests can read the stored history of operator runs: file name, issue titles, root causes and
  ticket keys. Their dry-run previews also show the JIRA project key.
- The history stores a summary and the issues, not the runbook or the fix steps. The audit log
  has no screen yet: read the `audit_log` table directly.
- The pre-processor knows a fixed set of log formats. Lines in other formats are only searched
  for a level field and for error words, so a problem that is described in other words can be
  missed. Large files are cut to 20,000 lines and 40 error groups.
- On the free tier of Streamlit Community Cloud the app sleeps after a period without visitors.
  The first visit after that takes longer.

## Roadmap

- Keep run state in the database, so a run that waits for approval survives a reload or restart.
- Server-side sessions and rate limits per client, so a reload does not sign out and a new
  session does not reset the limits.
- More than one operator account, and a password reset.
- A check for an existing ticket before a retry, to rule out duplicates.
- Masking by meaning as well as by shape (names, host names), for example with a data loss
  prevention service.
- Schema migrations with a tool such as Alembic, an audit log page, the runbook stored with each
  incident, and more log formats (for example the service and time fields of JSON logs).

## Project layout

```text
app.py                     Streamlit entry point: decides which screen to show
code_freshness.py          Loads the code again when the files changed under a running app
run_cli.py                 Command-line run (always guest, dry run)
check_setup.py             Checks OpenRouter, Slack, JIRA and the database
make_password_hash.py      Creates the operator password hash
opspilot/
  models.py                Pydantic models for all data that moves between the steps
  state.py                 Graph state and the list of pipeline steps
  graph.py                 The LangGraph state machine
  pipeline.py              PipelineRunner: starts, pauses and resumes runs
  masking.py               Replaces sensitive values in a log by placeholders
  preprocessor.py          Step 0: parses and groups log lines
  prompts.py               All prompt text
  llm.py                   OpenRouter client, fallback model, validate and retry
  safety.py                Helpers that make untrusted text harmless
  agents/                  classifier, remediation, cookbook, jira_agent, notifier
  integrations/            http.py (shared HTTP rules), slack.py, jira.py
  storage/                 schema.py, db.py, repository.py, migrate.py
  ui/                      Streamlit screens: landing, sidebar, analysis, approval, results, history
  auth.py                  Sign-in, lockout, session timeout, guest quota
  quota.py                 The hourly budget of live runs that all guests share
  uploads.py               Upload validation and file name cleaning
  config.py                Loads and validates the 12 settings
  audit.py  errors.py  logging_setup.py  replay.py  samples.py  wording.py
samples/                   Three synthetic sample logs
saved_runs/                Recorded runs for "Replay saved run"
scripts/                   generate_saved_runs.py, secret_scan.py
tests/                     pytest suite (offline)
docs/screenshots/          Screenshots used in this README
.github/workflows/ci.yml   CI: lint, tests, pip-audit, secret scan
.streamlit/config.toml     Theme and safe Streamlit defaults
Dockerfile                 Container image (second deployment option, not tested yet)
requirements*.in, *.txt    Direct dependencies and the fully pinned versions
ruff.toml  pytest.ini      Tool settings
.env.example               The 12 setting names, without values
```

More documentation:

- [ARCHITECTURE.md](ARCHITECTURE.md): diagrams and how the parts work together.
- [WALKTHROUGH.md](WALKTHROUGH.md): a guided tour of every file.
- [DECISIONS.md](DECISIONS.md): the design decisions and their reasons.
- [SECURITY.md](SECURITY.md): the security measures and the known limits.
- [DEPLOYMENT.md](DEPLOYMENT.md): how to put the app online.
- [DEMO_SCRIPT.md](DEMO_SCRIPT.md): the script for the demo.
