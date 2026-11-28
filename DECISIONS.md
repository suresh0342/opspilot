# Decisions

Choices made while building OpsPilot unattended. Each entry says what was
decided and why, so it can be reviewed and changed later.

## Setup

| # | Decision | Why |
|---|----------|-----|
| 1 | The credentials file in the folder was named `env` (no dot). It was copied to `.env`; the original was left untouched. Both are git-ignored. | The brief says a `.env` exists and must not be overwritten. Copying changes nothing the owner wrote. `env` can be deleted once `.env` is confirmed to work. |
| 2 | Python 3.12, installed with `uv` (the machine only had Python 3.9). | The brief asks for 3.11+. Streamlit Community Cloud defaults to 3.12, so local and deployed versions match. |
| 3 | Commits use the GitHub "noreply" address of the repository owner. | The repository is public; this keeps a personal email address out of the commit history. Change with `git config user.email`. |
| 4 | Dependencies: `requirements.in` lists the direct dependencies; `requirements.txt` is generated from it and pins every package (also indirect ones). `requirements-dev.txt` adds the test and lint tools. No `pyproject.toml`. | Fully pinned installs are reproducible and auditable. Streamlit Community Cloud picks one dependency file by priority; keeping tool settings in `ruff.toml` and `pytest.ini` avoids any ambiguity with a `pyproject.toml`. |

## Models

| # | Decision | Why |
|---|----------|-----|
| 5 | Primary model `anthropic/claude-haiku-5.5`, fallback `openai/gpt-6-luna`. | Chosen from OpenRouter's models API on 2026-11-28: both list `tools` and `structured_outputs`, neither is a `:free` variant, they come from different providers, and both cost $0.10 per million input tokens and $0.50 per million output tokens. Each passed a small structured-output test (about 2.5 s) and a test with the real agent schemas. |
| 6 | Structured output uses `method="json_schema"` with `strict=True`, plus OpenRouter's `provider.require_parameters=true`. | The provider then enforces the schema while generating, and OpenRouter only routes to providers that support it. The alternative (`function_calling`) was rejected by the router for these models in the test. |
| 7 | `temperature` is not sent. | Neither chosen model lists `temperature` as a supported parameter. |
| 8 | The fallback is done in our code (try primary, then fallback), not with OpenRouter's server-side `models` list. | A client-side fallback also covers client timeouts, and the logs show which model answered. |
| 9 | `ChatOpenAI` from `langchain-openai` is used, as the brief requires. | The LangChain docs now suggest provider-specific packages for OpenAI-compatible services, but `ChatOpenAI` with OpenRouter's base URL was verified to work with both models. It is forced to the Chat Completions API (`use_responses_api=False`). |

## Pipeline

| # | Decision | Why |
|---|----------|-----|
| 10 | The graph state holds plain JSON data; each step validates it into Pydantic models. | LangGraph saves the state while a run waits for approval. Plain data can always be restored safely; the installed LangGraph warns that restoring custom classes from checkpoints will be blocked in a future version. Re-validating at every step also means no step trusts another blindly. |
| 11 | The LLM never writes evidence. It cites error-group IDs; code copies the evidence lines, counts and timestamps from the pre-processor. | Evidence shown to the user is always real log content and cannot be invented or altered by the model. |
| 12 | The Cookbook Agent returns structured sections; code renders the markdown checklist. | The runbook always has a valid format, and all model text passes one sanitiser before it becomes markdown (no links, images or HTML). |
| 13 | The JIRA Agent and the Notification Agent are deterministic code, not LLM calls. | They only place validated data into fixed templates. The LLM never decides whether, where or what to send to an external system, which removes a whole class of prompt-injection risks and makes these steps fast and free. |
| 14 | A failing step never raises. It stores a friendly message, and later steps skip themselves. | The user keeps the partial results (for example the issues) and sees one clear message instead of a crash. |
| 15 | Large logs: at most 20,000 lines are analysed, and at most 40 error groups (32,000 characters, about 8,000 tokens) are sent to the LLM. | Keeps every request far below the model limits and keeps cost predictable. The page says when a file was cut. |

## Roles, sign-in and storage

| # | Decision | Why |
|---|----------|-----|
| 16 | Guests can step through the approval gate, but their approval only ever produces dry-run payloads. | Judges can experience the full human-in-the-loop flow in one click. Real tickets still require the operator role, which is enforced inside the JIRA and Slack functions. |
| 17 | Guest runs are not stored in the database; only operator runs are. Guests can read the history. | The brief says guests have "read-only history". It also keeps anonymous visitors from writing to the database, and keeps one visitor's uploaded log details from being shown to other visitors. |
| 18 | Lockout: 5 failed sign-ins lock the session for 5 minutes. Operator sessions end after 30 minutes without activity. Operators can upload up to 5 MB (guests 1 MB). | The brief names the rules but not the numbers. These are common, conservative values and live in named constants. |
| 19 | Only operator sign-in attempts (success and failure) are written to the audit log, not "continue as guest". | A guest click is not an authentication event, and logging it would let anyone fill the audit table. |
| 20 | Tickets created from the bundled sample logs get the extra label `opspilot-test`. | Sample logs are synthetic, so those tickets are test data. The label makes them easy to find and bulk-delete after a demo. |
| 21 | The command line tool (`run_cli.py`) always runs as guest (dry run, nothing stored). | Real Slack posts and JIRA tickets should need a signed-in operator. |
| 22 | Only an operator's approval or rejection is written to the audit log; a guest's simulated decision is not. | A guest decision changes nothing outside the session, and anonymous visitors should not be able to add audit rows. |
| 23 | A failed run (for example the LLM was unreachable) is not stored and sends no Slack message. | History and Slack should only contain finished analyses. The user still sees the partial result and a clear message. |

## Reliability and checks

| # | Decision | Why |
|---|----------|-----|
| 24 | `check_setup.py` sends nothing visible by default. The Slack check posts an empty payload, which a live webhook rejects with HTTP 400 without posting. `--live` posts one message and creates one test ticket. | The checker runs often (after every phase and in the handoff), and the build was limited to two real Slack messages and two real tickets in total. |
| 25 | A retry is done once, and only for timeouts, connection errors, HTTP 429, 500, 502, 503 and 504. | These are the cases where a second try can help. A retried POST can in rare cases create a duplicate (if the first request succeeded but its answer was lost); this is listed under known limits in SECURITY.md. |
| 26 | The UI drives each run as a small state machine and can continue a run that Streamlit interrupted. | Streamlit stops the running script when the visitor clicks something. The next script run continues from the last finished step instead of losing the run. |

## Speed, replay and the real integration check

| # | Decision | Why |
|---|----------|-----|
| 27 | LLM calls ask for a low reasoning effort (`reasoning.effort = "low"`). | Both models "think" before answering by default. Measured on the first sample, the classifier call took about 10 s with the default and about 4.5 s with low effort, with equally good issues. A full analysis now takes 15 to 25 s instead of about 40 s. |
| 28 | The prompts ask for short answers: 2 to 4 fix steps of at most 25 words, at most 5 runbook sections of 5 steps. | Shorter answers are faster and easier to follow during an incident. |
| 29 | Saved runs are recorded as a guest with neutral settings (project `OPS`, channel `#ops-alerts`, no URLs). | The recordings are committed to a public repository, so they must not contain a real site address, channel name or ticket key. |
| 30 | A replay shows the recorded approval decision instead of asking again. | A replay is a recording. It must never call the LLM, Slack, JIRA or the database, and it must work when everything else is down. |
| 31 | The real integration check used exactly the allowed budget: 2 Slack messages and 2 JIRA tickets (`OPS-4` from `check_setup.py --live`, `OPS-5` from one operator run through the UI), both labelled `opspilot-test`. | Proves the real path end to end (issue type lookup, priority, description format, links, Slack post, audit log, history) while keeping test data small and easy to delete. |
| 32 | The history was filled with one operator run per bundled sample. Two of them were made with Slack and JIRA switched off (dry run). | Judges who open "Past incidents" see real stored runs, and the budget for real posts was not exceeded. |
| 33 | No global rate limit across sessions was added. (Revised in phase 5: see decision 35.) | The brief asks for a per-session guest limit. A visitor can get a new quota by opening a new session; each run is capped at a few thousand tokens. Setting a spending limit on the OpenRouter key is the recommended safety net (see HANDOFF.md and SECURITY.md). |
| 34 | OpenRouter may only route to providers that do not store prompts (`provider.data_collection = "deny"`). | Log excerpts can contain internal details. Both chosen models were tested and still answer with this restriction. |

## Changes after the independent review (phase 5)

A second AI agent that had not seen the build reviewed the finished code. These decisions were
made while fixing what it found.

| # | Decision | Why |
|---|----------|-----|
| 35 | All guests together get 40 live analyses per hour (`opspilot/quota.py`). The counter is kept in memory. This revises decision 33. | A new browser session resets the guest limit of 3 runs, so that limit alone does not cap the cost. With the shared budget the LLM cost of guests stays below about 20 US cents per hour, whatever visitors do. In memory is enough for one server process and needs no database; a restart only resets the count. |
| 36 | A file that OpsPilot cannot read is never reported as healthy. A line in an unknown format gets its level from a level field or from error words. If no level can be worked out for more than half of the lines, the results carry a warning. If nothing at all is found in such a file, the run stops with an explanation. | The review showed that an indented log, a JSON log or a syslog-style log led to "No issues found" and an all-clear message for Slack. A wrong all-clear is the most harmful answer a triage tool can give. "More than half" is a simple rule that leaves logs with a few odd lines alone. |
| 37 | A live run that fails before the AI produced anything does not count against the guest's 3 runs. The shared budget (decision 35) is only given back when no AI call was made at all. | An outage of the AI service or a file that cannot be read should not lock a visitor out. Because the shared budget keeps its count after an attempted AI call, forcing failures does not give anybody free calls. |
| 38 | From the end of the runbook step until a run has paused or finished, the page is not redrawn. A spinner is shown instead of the last steps one by one. This refines decision 26. | Streamlit can stop the script at any redraw, for example when the visitor clicks something. A JIRA or Slack step that is stopped half-way would run again and create its tickets or its message twice. |
| 39 | An answer of the model that does not fit the schema, is not JSON or was cut off counts as invalid output: the same model is asked once more, with the broken rule as feedback. Only a failed or timed-out call goes to the fallback model. | The review showed that such answers were treated like an outage. The fallback model then got the same request without any feedback, and the "one retry with feedback" rule was skipped. |
| 40 | When JIRA answers "created" but sends no usable ticket key, the ticket counts as created: it is shown and audited as real, without a link. | The ticket very likely exists. Calling it a dry run would be wrong and would keep a real ticket out of the audit log. |
| 41 | Writing an audit entry is retried once after a connection problem, like saving a run. In rare cases this can store an entry twice. | The database can be asleep when the first statement arrives. For an audit log a double entry is better than a missing one. |
| 42 | The "Past incidents" page reuses an answer of the database for 30 seconds. A failed read is not remembered, and saving a run clears the memory. | Streamlit runs the page again on every click, which repeated the same queries each time. |
| 43 | Text from the log and from the model loses every Unicode control and format character (zero-width characters, text-direction marks, language tags). | Such characters can hide text or change the order in which it is shown. The price is small: a few scripts and emoji sequences that use joiner characters are drawn slightly differently. |
| 44 | CI runs on a push to `main` and on every pull request, not on a push to any branch. | A pull request from a branch of the repository would otherwise run every check twice. |
| 45 | At most 2 password checks run at the same time on the whole server. The others wait for their turn; none is refused. | One argon2 check needs 64 MiB of memory on purpose. Without a limit, a burst of sign-in attempts could use up the memory of a small server. With it, a flood only makes sign-in slower. |
| 46 | The stored password hash must lie inside a cost range: at least the minimum that OWASP recommends for argon2id (19 MiB, 2 passes, 1 thread; each value must reach its own minimum) and at most 256 MiB, 10 passes and 16 threads. | A weak hash is easy to guess once somebody gets hold of it. A huge one would make every sign-in attempt too expensive, also an attempt with a wrong username. Hashes from `make_password_hash.py` (64 MiB, 3 passes, 4 threads) are inside the range. |
| 47 | The dummy hash that is used for a wrong username is made with the same argon2 settings as the stored hash. | The time a sign-in takes must not show whether the username was right, whatever cost the stored hash has. |
| 48 | The secret scan also reads commit messages and merge commits, and it fails when a git command fails. | The brief forbids secrets in commit messages too. A scanner that reports "clean" when git did not answer would give false confidence. |
| 49 | The Slack summary lists every issue with the first step of its fix. Before, it listed only the three most severe. | Asked for by the owner after the first operator run on the deployed app: the counts at the top said six issues, but only three were listed, which looked like lost data. A list that is too long for one Slack block (3,000 characters) continues in the next block. |
| 50 | When the app's code is replaced while it is running, every open browser session starts again with a notice, and the shared caches are emptied. | Streamlit Community Cloud loads new code into the running app after a push. A session that began earlier kept its old pipeline: it still sent the old Slack layout, showed "Guest" and "dry run" to a signed-in operator and left the "Issues found" box empty. Found by the owner right after the first update of the deployed app. |
| 51 | Sensitive values in a log are masked before any other step: email addresses, IP addresses, card numbers, passwords, keys and tokens become placeholders. Addresses are numbered (`[IP-1]`), the rest is not (`[SECRET]`). | Asked for by the owner before judging: until then log lines went to the model provider as they were. Masking the complete text as the first step of the pre-processor gives one place to check, and it also covers Slack, JIRA and the database. The numbers keep the log useful: the model can still tell that one address fails again and again. Patterns find values by their shape, so this lowers the risk a lot but is not a guarantee (`SECURITY.md`, section 6). |
| 52 | On every run, before its imports, `app.py` checks whether the source files of the package are the ones that are loaded in memory, and loads the package again when they are not (`code_freshness.py`). | The push that added masking broke the deployed app with an ImportError. Streamlit Community Cloud replaces the files under the running server, and Streamlit only watches them while a visitor is connected. Nobody was connected, so the new `app.py` ran against the old modules in memory and asked for a function they did not have. The failure was reproduced locally (old version running, files swapped while no browser was connected), and the same server recovered on the next visit once this check was in place. Without it, every such update would need a manual "Reboot app". |
| 53 | After sign-in the page shows two quick-start buttons instead of the three-step guide. The guide stays on the landing screen only. The Pre-processor line of the pipeline and a pill on the landing screen name the masking. | Asked for by the owner while reviewing the page: step 1 of the guide ("Continue as guest") was shown to a visitor who had already entered, and the masking was only visible after a run. |
