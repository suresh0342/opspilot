# OpsPilot architecture

This document explains how OpsPilot is built: the pipeline, the parts around it, the data it
stores and the rules that keep it safe. File and function names are the real names in the code.
The reasons behind the choices are in [DECISIONS.md](DECISIONS.md). Setup and usage are in
[README.md](README.md).

Contents:

- Diagrams: [1. The LangGraph state machine](#1-the-langgraph-state-machine),
  [2. Components and the trust boundary](#2-components-and-the-trust-boundary),
  [3. One operator run as a sequence](#3-one-operator-run-as-a-sequence),
  [4. Database tables](#4-database-tables),
  [5. A run as the UI sees it](#5-a-run-as-the-ui-sees-it)
- [Shared graph state](#shared-graph-state)
- [Structured output, validation, retry and fallback](#structured-output-validation-retry-and-fallback)
- [Untrusted text at each boundary](#untrusted-text-at-each-boundary)
- [How dry-run mode is decided](#how-dry-run-mode-is-decided)
- [Error handling](#error-handling)
- [Configuration loading](#configuration-loading)
- [Testing strategy](#testing-strategy)

## Overview

OpsPilot is a Streamlit app around one LangGraph state machine. A log file passes through seven
steps: a pre-processor in plain Python, three LLM agents, a human approval gate, and two steps of
plain code that create JIRA tickets and post to Slack. The web UI (`app.py`) and the command line
(`run_cli.py`) run the same pipeline through `PipelineRunner` in `opspilot/pipeline.py`. Every
piece of data that moves between the steps is a Pydantic model from `opspilot/models.py`.

Three rules shape the design:

- Log content is untrusted, and so is everything the LLM writes about it.
- The LLM only returns data, and code validates it. The LLM never calls Slack, JIRA or the
  database.
- Every external service is optional. Without it, the matching feature is a dry run or is off.

| Step | Key in the code | Name | Uses the LLM |
|------|-----------------|------|--------------|
| 0 | `preprocessor` | Pre-processor | no |
| 1 | `classifier` | Log Classifier Agent | yes |
| 2 | `remediation` | Remediation Agent | yes |
| 3 | `cookbook` | Cookbook Agent | yes |
| 4 | `approval` | Human approval gate | no |
| 5 | `jira` | JIRA Agent | no |
| 6 | `notifier` | Notification Agent | no |

This table is `PIPELINE_STEPS` in `opspilot/state.py`. The live agent trace in the UI is drawn
from the same list.

## 1. The LangGraph state machine

```mermaid
flowchart TD
    begin(["START"]) --> pre["preprocessor: parses and groups log lines (code)"]
    pre --> clf["classifier: finds the issues (LLM)"]
    clf --> rem["remediation: proposes fixes (LLM)"]
    rem --> cook["cookbook: writes the runbook (LLM)"]
    cook --> route{"Critical issue found and no step failed?"}
    route -->|"yes"| appr["approval: interrupt pauses the run"]
    route -->|"no"| notify["notifier: Slack summary (code)"]
    appr -.->|"critical issue IDs"| person(["Person: UI form or CLI flag"])
    person -.->|"Command(resume=decision)"| appr
    appr --> tickets["jira: tickets for approved issues (code)"]
    tickets --> notify
    notify --> finish(["END"])
```

`build_graph` in `opspilot/graph.py` creates one node per step and connects them. There is one
conditional edge. After the `cookbook` node, the function `_route_after_cookbook` looks at the
state. It returns `approval` when at least one issue is critical and no step has failed.
Otherwise it returns `notifier`, so steps 4 and 5 are skipped.

The `approval` node calls LangGraph's `interrupt` with the IDs of the critical issues. This stops
the graph and hands the IDs to the caller. The state of the run stays in the checkpointer (an
`InMemorySaver`), stored under the run ID. When the caller sends `Command(resume=decision)`,
LangGraph runs the node again from its first line, and this time `interrupt` returns the
decision. `_read_decision` then cleans the decision: only critical issues of this run can be
approved, and everything else counts as rejected, also when the answer is unusable.

Every node except `approval` is wrapped by `_traced`. The wrapper reports "running" to the live
trace, measures the time and catches every exception (see [Error handling](#error-handling)).
The `approval` node is not wrapped: `interrupt` works by raising a `GraphInterrupt` exception,
and `_traced` would catch it and report a failed step.

## 2. Components and the trust boundary

```mermaid
flowchart LR
    subgraph untrusted["Untrusted content (trust boundary)"]
        logfile["Log file: name and text"]
        answer["LLM answer, built from log text"]
    end

    subgraph entry["Entry points"]
        ui["Streamlit UI: app.py, opspilot/ui"]
        cli["CLI: run_cli.py"]
    end

    subgraph core["Pipeline"]
        runner["PipelineRunner: pipeline.py"]
        lgraph["LangGraph graph: graph.py"]
        pre["Pre-processor: masking.py, preprocessor.py"]
        llmagents["LLM agents: classifier, remediation, cookbook"]
        codeagents["Code agents: jira_agent, notifier"]
        llm["LLM client: llm.py"]
        clients["Integrations: http.py, slack.py, jira.py"]
        storage["Storage: storage/repository.py"]
    end

    subgraph external["External services"]
        primary["OpenRouter: primary model"]
        fallback["OpenRouter: fallback model"]
        slack["Slack incoming webhook"]
        jira["Jira Cloud REST API"]
        db[("Postgres: incidents, issues, audit_log")]
    end

    logfile -->|"validate_upload, safe_filename"| ui
    logfile -->|"validate_upload, safe_filename"| cli
    ui --> runner
    cli --> runner
    runner --> lgraph
    lgraph --> pre
    lgraph --> llmagents
    lgraph --> codeagents
    llmagents -->|"wrap_untrusted, SECURITY_RULES"| llm
    llm -->|"strict JSON schema"| primary
    llm -.->|"if the primary call fails"| fallback
    primary --> answer
    fallback -.-> answer
    answer -->|"Pydantic and agent checks, one retry"| llmagents
    codeagents --> clients
    clients -->|"operator only, https"| slack
    clients -->|"operator only, https"| jira
    ui -->|"history, sign-in audit"| storage
    lgraph -.->|"audit entries"| storage
    storage -->|"bound parameters"| db
```

- **Entry points.** The Streamlit UI and the CLI both create a `PipelineRunner`. The CLI always
  passes the guest role and has no storage. It posts nothing to Slack, creates no ticket and
  saves or audits nothing.
- **Pipeline.** `PipelineRunner` hides LangGraph behind a few methods: `begin`, `advance`,
  `status`, `pending_approval`, `decide`, `result` and `forget`. The command line and the
  scripts have no person at the approval gate, so they use `advance_unattended`, which decides
  by rule and runs to the end. The graph calls the pre-processor and the agents in
  `opspilot/agents/`.
- **LLM client.** `OpenRouterLLM` in `opspilot/llm.py` holds one `ChatOpenAI` client per model.
  Both clients point at OpenRouter. The agents only know the small `StructuredLLM` protocol, so
  tests can pass a fake.
- **Integrations.** `request_with_retry` in `opspilot/integrations/http.py` is the only function
  that makes HTTP calls to Slack and JIRA. `slack.py` and `jira.py` decide between a real call
  and a dry run.
- **Storage.** `Storage` in `opspilot/storage/repository.py` is the only way the app talks to
  the database. The UI uses it to save finished operator runs and to read the history. Its
  `record_audit` method is handed to the pipeline as the audit function (`PipelineDeps.audit`).
  The approval node and the Slack and JIRA clients call that function.

Some objects are shared and some are private. `get_settings`, `get_llm`, `get_storage` and
`get_guest_run_budget` in `opspilot/ui/session.py` are cached with `st.cache_resource`: all
visitors share one settings object, one LLM client, one database connection pool and one counter
of live guest runs (`GuestRunBudget` in `opspilot/quota.py`). The sign-in state (`AuthSession`), the
`PipelineRunner` with its checkpointer and the current run live in `st.session_state`: one copy
per browser session.

**The trust boundary.** The box on the left holds the two kinds of content that OpsPilot does
not control: the log file (name and text) and the answers of the LLM, which are built from log
text. Nothing leaves that box unchecked. The labels on the arrows name the checks:
`validate_upload` and `safe_filename` for the file, `wrap_untrusted` and `SECURITY_RULES` on the
way into a prompt, and Pydantic validation on the way back. Bundled samples skip the upload
check but are treated as untrusted in every later step. The section
[Untrusted text at each boundary](#untrusted-text-at-each-boundary) lists all checks.

## 3. One operator run as a sequence

```mermaid
sequenceDiagram
    autonumber
    actor Op as Operator
    participant UI as Streamlit UI
    participant R as PipelineRunner
    participant G as Graph nodes
    participant L as OpenRouter
    participant J as Jira Cloud
    participant S as Slack
    participant DB as Storage and Postgres

    Op->>UI: sign in with username and password
    UI->>DB: audit sign_in_success
    Op->>UI: Run analysis
    UI->>R: begin(run_id, raw_log, role=operator)
    UI->>R: advance(run_id)
    R->>G: stream(initial state)
    Note over G: preprocessor groups the log lines, no LLM
    G->>L: classifier prompt
    L-->>G: ClassifierOutput
    G->>L: remediation prompt
    L-->>G: RemediationOutput
    G->>L: cookbook prompt
    L-->>G: RunbookOutput
    G-->>R: trace rows, then interrupt with the critical issue IDs
    R-->>UI: status AWAITING_APPROVAL
    UI-->>Op: approval form, one checkbox per critical issue
    Op->>UI: Approve selected
    UI->>R: decide(run_id, decision)
    UI->>R: advance(run_id)
    R->>G: stream(Command(resume=decision))
    G->>DB: audit ticket_approved or ticket_rejected
    G->>J: GET issue types of the project
    G->>J: POST /rest/api/3/issue
    J-->>G: 201 with the ticket key
    G->>DB: audit jira_ticket_created
    G->>S: POST summary to the webhook
    S-->>G: 200 ok
    G->>DB: audit slack_post
    G-->>R: last trace rows
    R-->>UI: status FINISHED
    UI->>R: result(run_id)
    UI->>DB: save_incident(result)
    UI->>R: forget(run_id)
    UI-->>Op: issues, fixes, runbook and payloads
```

The diagram shows an operator run with at least one critical issue. "Graph nodes" stands for the
nodes in `opspilot/graph.py` together with the agents and the Slack and JIRA clients they call.
Each LLM request is answered by the primary model, or by the fallback model if the primary call
fails.

- Nothing is sent before the decision. At the pause the issues, the fixes and the runbook exist
  and are shown, but there is no ticket and no Slack message yet.
- The audit entries are written in this order: `sign_in_success`, then `ticket_approved` or
  `ticket_rejected` for each critical issue, then `jira_ticket_created`, then `slack_post`.
  `tests/test_app.py` checks this order.
- The Slack message is built after the JIRA step, so it can link the new tickets.
- The UI saves the incident after the run has finished (`save_to_history` in
  `opspilot/ui/analysis.py`). The graph does not write incidents. Guest runs and failed runs are
  not saved.
- Between the end of the cookbook step and the pause, and again between the decision and the
  saved incident, the UI does not redraw the page (see
  [A run as the UI sees it](#5-a-run-as-the-ui-sees-it)).
- A guest run follows the same sequence, but the calls to Jira and Slack are replaced by dry-run
  results and no audit entry is written.

## 4. Database tables

```mermaid
erDiagram
    incidents ||--o{ issues : "has"

    incidents {
        int id PK
        string run_id "unique"
        string source_name
        string source_kind "sample or upload"
        string actor_role "guest or operator"
        text summary
        int lines_analysed
        int total_issues
        int critical_count
        int high_count
        int medium_count
        int low_count
        int duration_ms
        datetime started_at
        datetime finished_at "can be empty"
        datetime created_at
    }

    issues {
        int id PK
        int incident_id FK
        string issue_key "for example ISSUE-1"
        string title
        string category
        string severity
        string affected_service
        int occurrences
        text root_cause "can be empty"
        string jira_key "only for a real ticket"
    }

    audit_log {
        int id PK
        datetime created_at
        string actor_role "guest, operator or anonymous"
        string action
        string target
    }
```

The tables are defined in `opspilot/storage/schema.py` and created by
`python -m opspilot.storage.migrate`, which is safe to run again.

- **`incidents`**: one row per stored run. `run_id` is unique, so saving the same run twice
  changes nothing. A CHECK constraint keeps `total_issues` equal to the sum of the four counts.
  `summary` is one line such as "4 issues (2 critical, 1 high, 1 medium) from 248 log lines".
- **`issues`**: one row per issue of a run. `incident_id` points to `incidents.id` with
  `ON DELETE CASCADE`. `issue_key` is unique inside its incident. `root_cause` is the root cause
  hypothesis of the Remediation Agent. `jira_key` is only set for a ticket that was really
  created.
- **`audit_log`**: who did what, to what, and when. It has no link to the other tables. The code
  only adds rows. `action` is one of `sign_in_success`, `sign_in_failure`, `ticket_approved`,
  `ticket_rejected`, `slack_post` and `jira_ticket_created`. `target` is the word `operator` for
  a sign-in, `<run id>/<issue id>` for a decision, the ticket key for a ticket and the channel
  name (or the word `slack`) for a Slack post.

Raw log content is not stored. Every constraint and index has a name. The allowed values of the
CHECK constraints are read from the enums and types in `opspilot/models.py` and
`opspilot/audit.py`, so the database and the code cannot drift apart.

The database is optional. `get_engine` in `opspilot/storage/db.py` returns `None` when no usable
`DATABASE_URL` is set, and `Storage` then answers every call with `False` or `None`. Production
uses Postgres through psycopg 3. For a database on another host the engine asks for an encrypted
connection (`sslmode=require`), unless the URL sets `sslmode` itself. The tests use SQLite.

## 5. A run as the UI sees it

```mermaid
stateDiagram-v2
    state "Running" as running
    state "Awaiting approval" as awaiting
    state "Finished" as finished

    [*] --> running: begin, then advance
    running --> running: script run interrupted, advance is called again
    running --> awaiting: graph paused by interrupt
    awaiting --> running: decide, then advance
    running --> finished: stream ended
    finished --> [*]: forget
```

The three states are `RunStatus` in `opspilot/pipeline.py`. Streamlit runs `app.py` from top to
bottom on every click. `render_analysis_page` in `opspilot/ui/analysis.py` looks at the
`CurrentRun` object in `st.session_state` and draws the matching view:

- **Running.** `_drive_run` loops over `runner.advance(run_id)` and redraws the trace for every
  row it gets, up to the end of the cookbook step. From there `_finish_quietly` takes over: it
  reads the remaining rows without drawing anything, while a spinner is shown.
- **Awaiting approval.** The graph paused. `_finish_quietly` stores the waiting issue IDs and a
  preview of the results, and the next script run shows the approval form
  (`render_approval_panel`). Submitting the form calls `runner.decide`, and the run is running
  again.
- **Finished.** The stream ended, either because the last step is done or because a step failed
  and the rest was skipped. `_finish_quietly` takes the result, saves an operator run to the
  history and calls `runner.forget`.

**How an interrupted script run continues.** Streamlit stops the running script when the visitor
clicks something. It can only do that at a moment when the script draws something. If it happens
inside the loop of `_drive_run`, the code after the loop in `advance` never runs, so the status
stays `RUNNING`. The next script run sees a run without a result and calls `_drive_run` again.
`advance` then asks `_next_input` what to send to the graph: the initial state on the first
call, `Command(resume=...)` after a decision, and `None` in every other case. `None` tells
LangGraph to continue from the last saved checkpoint. The test
`test_an_interrupted_run_continues_where_it_stopped` in `tests/test_pipeline.py` checks that
finished steps are not repeated.

**Why the last steps are not drawn live.** A step that is stopped half-way has done its work but
has not saved its result, so it runs again when the run continues. For the three LLM steps that
costs one more LLM call and nothing else. The steps after the runbook are different, because
they send things: the approval gate writes audit entries, the JIRA step creates tickets and the
last step posts to Slack. Running one of them twice would create duplicates. So `_finish_quietly`
makes no Streamlit call at all until the run has paused or finished and its outcome is stored in
`CurrentRun`. A click during that time is handled afterwards. The test
`test_nothing_is_drawn_while_tickets_and_messages_are_being_sent` in `tests/test_app.py` checks
this.

Three more rules protect this state machine. A live run is counted against the guest limits
when it starts, so interrupting runs does not get around them. While a run is running or
waiting, `live_run_block_reason` refuses to start a second one. A run that failed before the AI
produced anything is given back to the visitor (`_give_back_unused_quota`).

"Replay saved run" uses the same views but runs nothing. `_play_replay` shows the recorded trace
rows one by one and then the recorded result.

## Shared graph state

`PipelineState` in `opspilot/state.py` is a `TypedDict`. Every key is optional.

| Key | Written by | Content |
|-----|------------|---------|
| `run_id`, `source_name`, `source_kind`, `role`, `raw_log`, `started_at` | `PipelineRunner.begin` | The inputs of the run |
| `preprocess` | `preprocessor` | `PreprocessResult` |
| `issues` | `classifier` | List of `Issue` |
| `remediations` | `remediation` | List of `Remediation` |
| `runbook` | `cookbook` | `Runbook` |
| `approval` | `approval` | `ApprovalDecision` |
| `jira_tickets` | `jira` | List of `JiraTicket` |
| `slack` | `notifier` | `SlackResult` |
| `trace` | Every step | One `AgentTrace` row per step |
| `error` | A step that failed | The friendly message |

The state holds plain JSON data: dicts, lists, strings and numbers. It does not hold Pydantic
objects. There are three reasons.

1. LangGraph saves the state between steps and must restore it when a run continues after the
   approval pause. Plain data can always be saved and restored. `DECISIONS.md` (decision 10)
   notes that the installed LangGraph warns that restoring custom classes from checkpoints will
   be blocked in a future version.
2. Each node turns the parts it needs back into Pydantic models, for example with
   `Issue.model_validate`, and stores its own result with `model_dump(mode="json")`. So every
   step validates its input again and no step trusts another step blindly.
3. `PipelineRunner.result` builds one validated `RunResult` from the state. The UI shows that
   object, and the files in `saved_runs/` contain the same model as JSON.

Details worth knowing:

- Each result key is written by exactly one step.
- `trace` is the only key with a reducer (`operator.add`). LangGraph appends new rows to the
  list instead of replacing it.
- The pre-processor sets `raw_log` to an empty string when it is done. The full log is not kept
  in the later checkpoints.
- The role is stored as text. `_role` in `opspilot/graph.py` treats every unexpected value as
  guest.

## Structured output, validation, retry and fallback

All three LLM agents use the same path through `opspilot/llm.py`.

1. The agent takes its system prompt (rules only) and builds its user prompt (the data) with
   the functions in `opspilot/prompts.py`.
2. The agent calls `generate_validated` with the prompts, the Pydantic model of the answer
   (`ClassifierOutput`, `RemediationOutput` or `RunbookOutput`) and its own `validate` function.
3. `OpenRouterLLM.generate` sends the request to the primary model with
   `with_structured_output(schema, method="json_schema", strict=True)`. The provider then
   enforces the schema while it generates. The extra option `provider.require_parameters` makes
   OpenRouter route only to providers that support this, `provider.data_collection = "deny"`
   limits routing to providers that do not store prompts, and `reasoning.effort = "low"` keeps
   each call fast.
4. If the call raises an error or times out, the same request goes to the fallback model. Only
   the type of the error is logged. If no model answers, `LLMUnavailableError` is raised.
5. If a model answered but the answer does not fit the Pydantic model, is not JSON or was cut
   off at the token limit, `InvalidOutputError` is raised. This is not an outage, so the
   fallback model is not asked. The Pydantic models also clean and limit the text: `clean_text`
   removes control characters and other characters that cannot be seen, joins lines and cuts
   the length.
6. The agent's `validate` function applies the rules that a schema cannot express and builds
   the final objects. The classifier checks that every cited group ID exists. The Remediation
   Agent checks for exactly one remediation per issue. The Cookbook Agent checks that no text is
   empty after sanitising. A broken rule raises `InvalidOutputError`.
7. On `InvalidOutputError`, `generate_validated` asks once more. It adds the reason to the
   user prompt. The reason is written by our code: `describe_schema_error` names only fields
   and broken rules, and `format_ids` repeats only values that look like real IDs. Free text
   written by the model is never copied there. A second invalid answer raises `AgentError`.

The retry and the fallback are independent. The retry starts with the primary model again.

Request settings: 45 seconds timeout per request, one retry inside the OpenAI client, at most
4,096 output tokens, reasoning effort "low", and no `temperature` (see decision 7). `ChatOpenAI`
is forced to the Chat Completions API. The model names come from `OPENROUTER_MODEL` and
`OPENROUTER_FALLBACK_MODEL`. Without a fallback model, only the primary is tried.

The LLM is not called when there is nothing to do: a log without warning or error lines makes
no LLM call at all.

## Untrusted text at each boundary

Log lines, file names and LLM answers are untrusted. Each place where such text crosses a
boundary has its own defence.

| Boundary | Risk | What the code does | Where |
|----------|------|--------------------|-------|
| Upload | Wrong file type, very large or binary file, hostile file name | Checks in this order: the extension is `.log` or `.txt`, the file is not empty, the size is within the limit of the role, no NUL bytes, valid UTF-8, not only blank space. The file name keeps only its last path part, loses control and invisible characters and is cut to 120 characters. Error messages never repeat the name or the content. | `opspilot/uploads.py` |
| Masking | Sensitive values in a log (email addresses, IP addresses, card numbers, passwords, keys, tokens) reach the model provider, Slack, JIRA or the database | The first thing `preprocess_log` does is to replace them in the complete text by placeholders such as `[IP-1]` and `[SECRET]`. The same address gets the same number within one log. No later step sees the original text, and the raw log is dropped from the graph state after this step. The patterns use bounded repeats, so a crafted line cannot make them slow. Values are found by shape only, so names and free text are not masked. | `opspilot/masking.py` |
| Pre-processing | A line that makes parsing slow, a huge input, a format that hides errors | Simple patterns, anchored at the start of the line, with parts that cannot overlap. Limits: 20,000 lines, 2,000 characters per line, 40 groups, 3 sample lines of 500 characters per group, 80 characters for a service name, 40 for a timestamp and 32,000 characters for all groups together. Log text is only read as data. A line in an unknown format is still searched for a level field and for error words. A file in which nothing is found and most lines are not understood stops the run (`health_unknown`), so it is never reported as healthy. | `opspilot/preprocessor.py`, `opspilot/graph.py` |
| Prompt | Prompt injection: log text that tries to instruct the model | System prompts contain rules only, and each one ends with `SECURITY_RULES`. Data enters only through `wrap_untrusted`: JSON between `untrusted_log_data` tags, with every angle bracket written as a JSON unicode escape, so the data cannot close the block. A reminder of the task follows the data. Only the fields a model needs are sent. IDs that are repeated outside the block pass `format_ids`. | `opspilot/prompts.py`, `opspilot/safety.py` |
| LLM answer | Invented values, extra fields, hostile or very long text | Strict JSON schema at the provider. Pydantic models with `extra="forbid"` and enums for severity and category. `clean_text` removes control characters and invisible characters (zero-width, text direction) and limits text to 160, 500 or 1,500 characters. Evidence lines, counts and timestamps are copied by code from the pre-processor, never written by the LLM. | `opspilot/models.py`, `opspilot/agents/` |
| Markdown (runbook) | Links, images, HTML, fake headings or list items | `plain_markdown` runs on every LLM text: links and images are reduced to their visible text, angle brackets and the `&` of a character reference are escaped, characters with a meaning in markdown get a backslash, and line breaks are removed. Bare web and email addresses are shown as inline code, so the viewer does not turn them into links. Code decides the layout. The file name is shown as inline code. `st.markdown` is used without HTML support. | `opspilot/agents/cookbook.py`, `opspilot/safety.py`, `opspilot/ui/results.py` |
| HTML (browser) | Markup or script from a log line or from the LLM | Every HTML builder passes text through `escape_html`. Evidence lines and payloads are shown with `st.code`. Widget labels never contain text from the log or the LLM. A ticket link is only shown for an `https://` URL built by the JIRA client. | `opspilot/ui/`, `opspilot/safety.py` |
| Slack | Mentions such as `<!channel>`, links, a broken layout | `_safe` puts each untrusted text on one line, escapes `&`, `<` and `>` with `escape_slack` and limits the length. Text objects are sent with `verbatim` switched on. The only links are ticket links built by code, and only for a clean `https://` URL. Sections stay below Slack's limit of 3,000 characters. | `opspilot/agents/notifier.py` |
| JIRA | Markup in the ticket, a hostile ticket key in the answer | The description is an Atlassian Document Format tree of plain text nodes, which JIRA does not read as markup. The summary is one line of at most 255 characters. Labels are fixed by code. Answers from JIRA are validated, and a ticket key must match `^[A-Z][A-Z0-9_]+-[0-9]+$` before it becomes a link. | `opspilot/integrations/jira.py` |
| Database | SQL injection, values that do not fit | Statements are built with SQLAlchemy, and values travel as bound parameters. `_fit` removes NUL characters and cuts text to the column size. CHECK constraints limit roles, severities, categories and actions. | `opspilot/storage/repository.py`, `opspilot/storage/schema.py` |
| Application logs | Secrets or log content in the logs | `log_event` writes event names and small facts. `log_failure` logs an exception by its type and the place in the code, never with its message. `redact` masks known secret values and text that looks like a secret. URLs, headers and bodies of HTTP calls are not logged. | `opspilot/logging_setup.py`, `opspilot/integrations/http.py` |

The LLM has no tools, and the JIRA Agent and the Notification Agent are plain code. So even a
successful prompt injection could only change what the LLM says: the issues it reports, their
severity, the fixes and the runbook text. It could not send anything, choose a recipient or
create a ticket without a person's approval.

## How dry-run mode is decided

A dry run means: the exact payload is built and shown, but nothing is sent. The function that
would make the call takes the decision, so no caller can skip it.

**Slack**: `post_to_slack` in `opspilot/integrations/slack.py` checks in this order.

| Condition | Result |
|-----------|--------|
| The role is not operator | Dry run. The note says that guests never post to Slack. |
| `SLACK_WEBHOOK_URL` is not set | Dry run. The note says that Slack is not configured. |
| The call fails, also on the one retry | Dry run. The note says that Slack could not be reached. |
| The answer is not HTTP 200 with the text `ok` | Dry run. The note gives the status code. |
| None of the above | The message is posted. Audit entry `slack_post`. |

**JIRA**: `dry_run_reason` and `create_ticket` in `opspilot/integrations/jira.py` check in this
order.

| Condition | Result |
|-----------|--------|
| The role is not operator | Dry run. The note says that guests never create tickets. |
| One of the four JIRA settings is missing | Dry run. The note says that JIRA is not configured. |
| The call fails, also on the one retry | Dry run. The note says that JIRA could not be reached. |
| HTTP 400 that blames the `priority` field | The ticket is sent once more without a priority and with the label `severity-<level>`. |
| The answer is not HTTP 201 | Dry run. The note gives the status code. |
| HTTP 201 without a valid ticket key | The ticket counts as created: audit entry `jira_ticket_created`, but no key and no link are shown. The note says to look for it on the JIRA board. |
| None of the above | The ticket is created. Audit entry `jira_ticket_created`. |

More rules:

- Both functions check the role first.
- The role comes from the graph state. `PipelineRunner.begin` stores it. The UI passes the role
  of the signed-in session. `run_cli.py` and `scripts/generate_saved_runs.py` always pass guest.
- The JIRA Agent (`create_jira_tickets`) decides which issues get a ticket: critical and
  approved. If an ID is listed as approved and as rejected, the rejection wins. For a dry run
  JIRA is not contacted at all, not even to look up the issue type.
- Tickets made from a bundled sample get the extra label `opspilot-test`.
- The side panel shows "live" or "dry run" for Slack and JIRA, for the current role
  (`_render_status` in `opspilot/ui/sidebar.py`).
- The retry in `request_with_retry` happens once, after one second, and only for a timeout, a
  connection error or HTTP 429, 500, 502, 503 or 504.

## Error handling

The rule: no step raises, and the visitor never sees a stack trace. The visitor gets one clear
message and keeps the results that already exist.

| Where | What is caught | What happens |
|-------|----------------|--------------|
| `_traced` in `opspilot/graph.py` | An `OpsPilotError` raised by a step | The step is shown as failed with the error's `user_message`. The message is stored in `state["error"]`. |
| `_traced` | Any other exception | The same, with the fixed text "Something went wrong in this step. Please try again." Only the type of the exception and the place in the code are logged. |
| The pre-processor step | A file in which nothing was found and most lines were not understood, or a file without log lines | The step fails with an explanation of the formats OpsPilot reads. "No issues" would only be a guess. |
| Later steps | `state["error"]` is set | Each one adds a "skipped" row and does nothing. The route after `cookbook` goes straight to `notifier`, which is skipped too. A failed run sends no Slack message. `complete_trace` adds a "skipped" row for the two steps that were not reached. |
| `PipelineRunner.advance` | Anything that still escapes from the graph | The run is marked as crashed, and `result` reports the same fixed text. |
| `generate_validated` | Invalid LLM output (wrong shape, not JSON, cut off, or a broken rule of the agent) | One retry on the same model with the broken rule as feedback, then `AgentError`. |
| `OpenRouterLLM.generate` | A model call that fails or times out | The fallback model, then `LLMUnavailableError`. |
| `post_to_slack`, `create_ticket` | Connection errors and unexpected status codes | A dry-run result with a note. The run goes on. |
| `Storage` methods | Database errors | A write (saving a run, an audit entry) is tried once more after a connection problem. Then `False` or `None`. The UI says that the run was not saved or that the history is not available. |
| `build_settings` | A setting with a wrong format | The value is dropped, and a message is added to `Settings.problems`. |
| `validate_upload` | A file that cannot be analysed | `UploadError` with a message that says what to do. |
| `app.py` | Any exception while a page is drawn | "Something went wrong on our side. Please reload the page and try again." |

All exception types of the app are in `opspilot/errors.py`. They derive from `OpsPilotError` and
carry a `user_message` that is safe to show: plain language, no stack trace, no secrets.
`.streamlit/config.toml` sets `showErrorDetails = "none"`, so Streamlit itself never shows
Python error details either. A run that failed is not saved to the history.

Logs go to stderr as one JSON object per line (`opspilot/logging_setup.py`). They contain event
names, counts, durations, exception types and the place in the code where an exception was
raised. They never contain the message of an exception.

## Configuration loading

`load_settings` in `opspilot/config.py` reads the 12 settings listed in `ENV_KEYS`. The same
names are used in every source.

1. `load_dotenv` loads the `.env` file of the project folder. It never overrides a variable
   that is already set in the real environment.
2. For each name the value is taken from the environment. If it is missing there and Streamlit
   secrets are switched on, the value is taken from `st.secrets`. So the priority is:
   environment variable, then `.env`, then Streamlit secrets.
3. `build_settings` removes surrounding spaces and one pair of quotes, skips empty values and
   runs a format check per name. Examples: a model must look like `provider/model-name`, the
   Slack webhook must start with `https://hooks.slack.com/`, the password hash must be a
   complete argon2id hash whose cost is neither too low nor too high.
4. A value that fails its check is dropped. A message that does not contain the value is added
   to `Settings.problems`. Only that one feature is switched off. Loading never raises.
5. Secret values are wrapped in `SecretStr`, so they show as stars if a settings object is ever
   printed. The `Settings` object cannot be changed after loading.

The app calls `load_settings` once per server process (`get_settings` in
`opspilot/ui/session.py`, cached with `st.cache_resource`), so a changed setting needs a
restart. Right after loading, `configure_logging` receives the secret values, and the log
formatter masks them in every line. The command-line tools call `load_settings` without
Streamlit secrets.

The rest of the code asks the settings object simple questions: `llm_configured`,
`slack_configured`, `jira_configured`, `operator_sign_in_configured` and `database_configured`.

## Testing strategy

The suite has about 1,100 tests and runs with `pytest` in a few seconds. It is fully offline.

**Safety nets** (`tests/conftest.py`, applied to every test automatically):

- `no_network` makes every attempt to open a network connection fail the test.
- `no_real_settings` disables the `.env` file and removes the 12 settings from the environment.
  A test can never use a real credential.
- `no_retry_pause` skips the pause before an HTTP retry, so the suite stays fast. The retry
  itself still happens.

**Test doubles**:

- `FakeLLM` in `tests/fakes.py` returns scripted answers and records the prompts it received.
- `tests/test_llm.py` runs the real `ChatOpenAI` client and replaces only its HTTP layer
  (`httpx.MockTransport`). These tests show how the app reacts to what a model really sends
  back: a good answer, an error status, an answer that breaks the schema or one that is cut off.
- `respx` mocks the HTTP calls to Slack and JIRA.
- SQLite, in memory or in a temporary file, stands in for Postgres.
- Time is passed in: the sign-in functions accept `now`, and the retry helpers accept a `sleep`
  function. No test waits for real.
- `tests/factories.py` builds fake settings and model objects.

**Levels**:

| Level | Files | What it shows |
|-------|-------|---------------|
| Unit | A test file for nearly every module, for example `test_preprocessor.py`, `test_auth.py`, `test_storage.py` | Each rule alone: every log format, lockout and timeout, upload checks, constraints, redaction |
| Agents | `test_classifier.py`, `test_remediation.py`, `test_cookbook.py`, `test_jira_agent.py`, `test_notifier.py` | Validation of LLM answers, the retry, payloads and escaping |
| Pipeline | `test_pipeline.py`, `test_run_cli.py` | The real graph with a fake LLM: the pause at the gate, the path without critical issues, roles, failures, an unreadable log, an interrupted run, the command line |
| UI | `test_app.py` | The real `app.py`, run headless with Streamlit's `AppTest`: sign-in, guest limits, uploads, approval, replay, history, the app without a database |

**Security tests** are part of the suite. `tests/test_prompts.py` feeds hostile log lines,
including the fixture `tests/fixtures/prompt_injection.log`, through the prompt builders and
checks that the text stays inside the data block. `tests/test_cookbook.py` and
`tests/test_safety.py` read the output with a real markdown parser (markdown-it-py) to show that
hostile text cannot become a link, an image or HTML. `tests/test_pipeline.py` checks that a
guest run makes no HTTP call even when Slack and JIRA are configured.

**Consistency tests** keep code and files in step. Examples: `.env.example` must list exactly
the supported settings, the classifier prompt must name every severity and category, and every
committed saved run must be complete and a pure dry run.

**Not covered by automatic tests**: real calls to OpenRouter, Slack, JIRA and Postgres. They
are checked by hand with `python check_setup.py`.

CI (`.github/workflows/ci.yml`) runs the lint, the formatting check, the tests, `pip-audit` and
the secret scan on every push to `main` and on every pull request.
