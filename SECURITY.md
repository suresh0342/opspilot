# Security

OpsPilot reads log files, asks an AI model (LLM) to analyse them, and can post to Slack and create
JIRA tickets. This page is a short threat model. It says what is protected, what can go wrong, how
the code handles it and what is still open.

It describes the code as of 2026-11-28. The app was built in a 24-hour hackathon and has had no
outside security review.

## 1. Scope and assumptions

- **Public demo app.** Anyone on the internet can open it.
- **Anonymous guests.** A guest enters with one click. A guest gets 3 live analyses per session,
  uploads up to 1 MB and a read-only history. Slack and JIRA are always a dry run for guests.
- **One operator.** There is one operator account, set in the configuration. Nobody can register.
  Only an operator run can post to Slack or create a JIRA ticket.
- **Log files are untrusted.** Logs contain text chosen by outsiders (user agents, URLs, form
  fields). Any line may be written to trick the model or the browser.
- **LLM output is untrusted.** It is derived from the log.
- **Third-party LLM.** The models are called through OpenRouter, so parts of the log leave the app.
- **Out of scope:** the security of the hosting platform, GitHub, OpenRouter, the model providers,
  Slack, Atlassian and the database provider, and attacks on the owner's own computer.

## 2. Assets

| Asset | Why it matters |
|---|---|
| API keys and tokens: OpenRouter API key, Slack webhook URL, JIRA API token, database URL, operator password hash | Each one gives direct access to a paid or private service. |
| The operator account | It is the only way to cause real Slack posts and real JIRA tickets. |
| The Slack channel and the JIRA project | People act on what appears there. Spam, fake tickets and mass mentions do harm. |
| The incident history and the audit log | They must stay correct. The audit log records sign-ins, approvals, tickets and posts. |
| The content of uploaded logs | Real logs can hold personal data, internal host names or secrets. |
| The LLM budget | Every live analysis costs money. |

## 3. Trust boundaries

1. **Browser to app.** Everything the browser sends is untrusted: clicks, form fields, the uploaded
   file and its name. Sign-in state and counters are kept on the server, in Streamlit's session
   state. Limits are checked again on the server, not only by disabling a button.
2. **App to LLM, through OpenRouter.** The app sends its rules and one data block with log excerpts
   over HTTPS. The answer is checked against a schema and against the app's own rules before use.
3. **App to Slack and JIRA.** Only an operator run makes these calls. They go through one function
   that accepts `https://` addresses only, sets a timeout and does not follow redirects.
4. **App to database.** PostgreSQL through SQLAlchemy. Only operator runs are stored, and only as a
   summary: file name, counts, issue titles, affected service, root cause text and ticket keys.
   Raw log lines are not stored. The app also works without a database.
5. **Log content to every output.** The same untrusted text reaches the prompts, the web page, the
   runbook, Slack, JIRA and the database. Each of them has its own protection (sections 4.1, 4.2
   and 4.5). The uploaded log itself is held in memory and is dropped from the run after the
   first step.
6. **Repository and CI to deployment.** Secrets live in local, git-ignored files (`.env`) and in
   the secret store of the host. The repository and the CI workflow hold none.

## 4. Threats and mitigations

Paths in the "Code" column are inside `opspilot/` unless they name another folder. Names in the
"Tests" column are test functions in `tests/`. All tests run offline.

### 4.1 The model and hostile log text

| Threat | How the app handles it | Code | Tests |
|---|---|---|---|
| Prompt injection: a log line tells the model to ignore its rules, lower a severity or reveal its prompt | System prompts hold rules only and end with fixed security rules. Log text enters a prompt only as JSON inside one marked data block. `<` and `>` are written as JSON escapes, so the text cannot close the block. A reminder follows the data. Only the fields the model needs are sent. The answer must match a strict JSON schema with fixed lists for severity and category. | `safety.py`: `wrap_untrusted`, `SECURITY_RULES`; `prompts.py`: `_user_prompt`; `llm.py`: `OpenRouterLLM.generate` | `test_prompts.py`: `test_hostile_text_cannot_close_or_open_a_data_block`, `test_every_system_prompt_ends_with_the_security_rules`; `test_safety.py`: `test_data_cannot_close_or_reopen_the_data_block` |
| Hostile text copied by the model comes back outside the data block | After a rejected answer the model gets feedback that names fields and rules only, never its own text. IDs are repeated only when they look like real IDs. | `llm.py`: `describe_schema_error`; `prompts.py`: `format_ids` | `test_llm.py`: `test_schema_feedback_never_repeats_model_text`; `test_prompts.py`: `test_a_model_that_copies_hostile_text_cannot_move_it_out_of_the_data_block` |
| The model is tricked into sending something | The JIRA step and the Slack step are plain code with no LLM call. The model never decides whether, where or what to send. A ticket is created only for a critical issue that a human approved. Only issue IDs of the current run can be approved. | `agents/jira_agent.py`: `create_jira_tickets`; `agents/notifier.py`: `build_slack_payload`; `graph.py`: `_read_decision` | `test_pipeline.py`: `test_only_critical_issues_of_this_run_can_be_approved`; `test_jira_agent.py`: `test_only_issues_that_are_critical_and_approved_get_a_ticket` |
| Invented or altered evidence | The model only cites group IDs. Code copies the evidence lines, counts and timestamps from the pre-processor. An unknown ID rejects the answer. Every fix must belong to exactly one existing issue. | `agents/classifier.py`: `_build_issues`, `_build_issue`; `agents/remediation.py`: `_match_to_issues` | `test_classifier.py`: `test_issue_combines_the_models_words_with_facts_from_the_groups`, `test_unknown_group_ids_are_rejected_and_named_in_the_feedback`; `test_remediation.py`: `test_wrong_issue_ids_are_rejected_and_listed_in_the_feedback` |
| The model recommends a harmful fix (delete data, switch off TLS checks) | The remediation and runbook prompts forbid destructive and unsafe actions. This is a prompt rule only: no code checks the steps. The app never executes a fix step, and every ticket ends with "Review before acting". | `prompts.py`: `REMEDIATION_SYSTEM_PROMPT`, `COOKBOOK_SYSTEM_PROMPT`; `integrations/jira.py`: `DESCRIPTION_FOOTER` | `test_prompts.py`: `test_remediation_prompt_asks_for_honest_and_safe_fixes` (checks the prompt wording only) |

### 4.2 Output: web page, runbook, Slack and JIRA

| Threat | How the app handles it | Code | Tests |
|---|---|---|---|
| Cross-site scripting through log or LLM text in the web page | Every such text goes through `escape_html` before it is placed in HTML. Raw log lines and payloads are shown with `st.code`, which shows plain text. Widget labels never contain log or LLM text. Raw HTML in markdown and JavaScript in `st.html` are never switched on. | `safety.py`: `escape_html`; `ui/theme.py`: `badge`; `ui/trace.py`: `_step_html`; `ui/results.py`; `ui/history.py`; `ui/approval.py` | `test_safety.py`: `test_escape_html_neutralises_markup`; `test_app.py`: `test_hostile_llm_text_is_shown_as_text_everywhere_on_the_page` |
| Markdown injection in the runbook: links, images, HTML, extra headings | The model returns plain fields and code builds the markdown. Links and images are reduced to their visible text. `<` and `>` become entities. Markdown symbols such as backticks, asterisks and brackets get a backslash. Line breaks are removed. Web and email addresses are shown as inline code, so the viewer does not turn them into links. The file name is shown as inline code too. | `agents/cookbook.py`: `render_runbook_markdown`, `_llm_text`, `_generated_by`; `safety.py`: `plain_markdown` | `test_cookbook.py`: `test_a_parser_finds_no_link_image_html_or_new_structure_in_hostile_text`, `test_random_mixes_of_markdown_symbols_never_change_the_document`; `test_safety.py`: `test_web_and_email_addresses_become_inline_code_not_links` |
| Slack injection: mass mentions such as `<!channel>`, disguised links | `&`, `<` and `>` are escaped in every untrusted text. The text is made one line and cut to a fixed length. Every formatted text object is sent with `verbatim: true`, so Slack adds no mentions or links by itself. The only links are ticket links built by the app. | `agents/notifier.py`: `_safe`, `_mrkdwn`, `_ticket_reference`; `safety.py`: `escape_slack` | `test_notifier.py`: `test_hostile_text_is_escaped_everywhere_in_the_message`, `test_every_mrkdwn_object_is_verbatim` |
| JIRA injection: markup or links in a ticket, a fake ticket key in JIRA's answer | The description is built in Atlassian Document Format from plain text nodes without link marks. The summary is one line of at most 255 characters. Labels and priority are set by code. A ticket key from JIRA is used in a link only if it has the shape of a key such as `ABC-12`. | `integrations/jira.py`: `build_description_adf`, `build_issue_payload`, `_read_ticket_key` | `test_jira.py`: `test_description_follows_the_adf_rules`, `test_summary_is_a_single_line_of_at_most_255_characters`, `test_success_status_without_a_valid_key_is_a_dry_run` |

### 4.3 Roles, sign-in and cost

| Threat | How the app handles it | Code | Tests |
|---|---|---|---|
| A guest triggers a real Slack post or JIRA ticket | The role check sits inside the two functions that make the calls. Any role other than operator gets a dry run before a request is made. An unknown role counts as guest. The command line tool always runs as guest. | `integrations/slack.py`: `post_to_slack`; `integrations/jira.py`: `dry_run_reason`, `create_ticket`; `graph.py`: `_role` | `test_slack.py`: `test_guest_never_posts_even_though_slack_is_configured`; `test_jira.py`: `test_guest_never_calls_jira_even_though_it_is_configured`; `test_pipeline.py`: `test_unknown_role_in_the_state_is_treated_as_guest` |
| Brute-forcing the operator password | Only an argon2id hash is stored (64 MiB of memory, 3 passes). Five failed attempts lock sign-in for that session for 5 minutes. A locked session is refused without checking the password. Input over 256 characters is refused before hashing. Each checked attempt is written to the audit log. The hash tool refuses passwords under 12 characters. | `auth.py`: `sign_in_operator`, `verify_operator_credentials`; `make_password_hash.py`: `_find_problem` | `test_auth.py`: `test_fifth_failure_locks_the_session`, `test_locked_session_refuses_the_correct_password_without_checking_it`; `test_app.py`: `test_five_failures_lock_the_sign_in_form` |
| Timing attack on sign-in: learning whether the username is right | One argon2 check always runs, against the real hash for the right username and against a dummy hash otherwise. Usernames are compared with `hmac.compare_digest`. A wrong username and a wrong password give the same message. | `auth.py`: `verify_operator_credentials`, `_dummy_hash` | `test_auth.py`: `test_wrong_username_still_costs_one_argon2_verification`, `test_wrong_username_and_wrong_password_look_exactly_the_same` |
| An operator session is left open | An operator session ends after 30 minutes without activity. The check runs on the next click, which then lands on the sign-in screen. A late click cannot revive the session. Sign-out clears the run data. The sign-in lives only in the server-side session, so a page reload also signs out. | `auth.py`: `is_session_expired`, `touch`; `app.py`: `main`; `ui/session.py`: `reset_session` | `test_auth.py`: `test_touch_cannot_bring_an_expired_operator_session_back`; `test_app.py`: `test_idle_operator_session_expires` |
| Anonymous visitors spend the LLM budget | A guest session gets 3 live analyses. The limit is checked inside the start function, is counted when a run starts and survives sign-out. One run at a time per session. Each run is small: at most 20,000 lines are read, at most 40 error groups and 32,000 characters of log lines go into a prompt, and an answer has at most 4,096 tokens. A log without errors or warnings needs no LLM call. A replay needs none. | `auth.py`: `can_start_live_run`, `record_live_run`; `ui/analysis.py`: `live_run_block_reason`, `start_live_run`; `preprocessor.py`: `_apply_caps`; `llm.py`: `MAX_OUTPUT_TOKENS` | `test_auth.py`: `test_guest_may_start_three_live_runs_and_no_more`; `test_app.py`: `test_guest_limit_is_enforced_inside_the_start_function_itself` |

### 4.4 Uploads and parsing

| Threat | How the app handles it | Code | Tests |
|---|---|---|---|
| Oversized, binary or wrongly encoded upload | The server checks in this order: name ends in `.log` or `.txt`, not empty, size (1 MB for guests, 5 MB for operators), no NUL bytes, valid UTF-8, not blank. Streamlit itself refuses files over 5 MB. The app only reads the file as text. Rejection messages never repeat the name or the content. | `uploads.py`: `validate_upload`; `ui/sidebar.py`: `_pick_source`; `.streamlit/config.toml` | `test_uploads.py`: `test_file_of_exactly_the_limit_passes_and_one_byte_more_fails`, `test_binary_content_is_rejected`, `test_text_that_is_not_utf8_is_rejected` |
| Hostile file name: path parts, control characters, right-to-left override, markup | The name is reduced to its last path part, made one line, stripped of invisible characters and cut to 120 characters. It is never used to build a file path. It is escaped again wherever it is shown: web page, runbook, Slack. | `uploads.py`: `safe_filename`; `agents/cookbook.py`: `_generated_by`; `agents/notifier.py`: `_safe` | `test_uploads.py`: `test_safe_filename_cleans_hostile_names`; `test_cookbook.py`: `test_hostile_file_name_stays_inside_its_inline_code` |
| Regular-expression denial of service in the pre-processor | Every line is cut to 2,000 characters before a pattern is tried, and at most 20,000 lines are read. The line patterns are anchored at the start of the line. | `preprocessor.py`: `preprocess_log`, `_parse_known_format`, `build_signature` | `test_preprocessor.py`: `test_hostile_long_lines_do_not_slow_parsing_down`, `test_twenty_thousand_lines_are_processed_quickly` |

### 4.5 Secrets, database and outside services

| Threat | How the app handles it | Code | Tests |
|---|---|---|---|
| Secrets leak into the repository | `.gitignore` excludes `.env`, `env`, `*.local.txt` and `.streamlit/secrets.toml`. `.env.example` holds key names only. `scripts/secret_scan.py` checks the ignore rules, every file git would commit and every commit in the history. The CI workflow runs it. `.dockerignore` keeps the same files out of the image. | `.gitignore`; `.dockerignore`; `scripts/secret_scan.py`: `main`; `.github/workflows/ci.yml` | `test_config.py`: `test_env_example_lists_exactly_the_supported_keys` |
| Secrets leak into logs, error messages or the web page | Secrets are held as `SecretStr`. Log lines are JSON events with small facts and pass a redaction step. Errors are logged by type only. The request logging of httpx and the pool logging of SQLAlchemy are switched off. A failed step shows a fixed friendly message. Streamlit's error details are switched off. Notes about Slack and JIRA never contain an address or a token. | `logging_setup.py`: `redact`, `JsonFormatter.format`; `config.py`: `build_settings`; `graph.py`: `_traced`; `app.py`; `.streamlit/config.toml` | `test_logging_setup.py`: `test_formatter_masks_secrets_in_message_and_fields`; `test_http.py`: `test_only_event_names_status_codes_and_error_types_are_logged`; `test_app.py`: `test_an_unexpected_error_shows_a_friendly_message_not_a_stack_trace` |
| A secret is sent to the wrong address | Slack and JIRA are called over `https://` only, and redirects are not followed. | `integrations/http.py`: `request_with_retry` | `test_http.py`: `test_redirects_are_not_followed`, `test_an_address_without_https_is_refused_before_any_call` |
| Database traffic is read on the network | A PostgreSQL URL for another machine gets `sslmode=require` when it does not set `sslmode` itself, so the connection is encrypted. | `storage/db.py`: `_tls_options`, `create_db_engine` | `test_storage.py`: `test_remote_postgres_without_sslmode_gets_tls_required`, `test_sslmode_from_the_url_is_respected` |
| SQL injection | All statements are built with SQLAlchemy and values travel as bound parameters. Filters come from fixed lists. Page numbers are kept in range. CHECK constraints limit columns to known values. | `storage/repository.py`: `Storage.list_incidents`, `_write_incident`; `storage/schema.py` | `test_storage.py`: `test_values_are_sent_as_parameters_and_never_as_part_of_the_sql`, `test_page_and_page_size_are_kept_in_range` |
| Anonymous writes to the database | Guest runs are not stored. Guest approvals and "Continue as guest" are not audited. The audit log accepts known actors and actions only. One write remains: a failed operator sign-in adds one audit row with fixed content. Nothing the visitor typed is stored. | `ui/analysis.py`: `save_to_history`; `graph.py`: `_approval_node`; `storage/repository.py`: `Storage.record_audit` | `test_app.py`: `test_guest_approval_finishes_the_run_with_dry_run_ticket_and_message`; `test_auth.py`: `test_audit_entries_are_exact_and_never_contain_what_was_typed` |
| Database outage | The database is optional. Storage functions return `False` or `None` instead of raising. Connecting is limited to 10 seconds. Saving a run is retried once and cannot store it twice. The analysis itself is not affected. | `storage/db.py`: `get_engine`; `storage/repository.py`: `Storage.save_incident` | `test_app.py`: `test_app_works_fully_without_a_database`; `test_storage.py`: `test_save_is_retried_once_after_a_connection_error` |
| Failing or slow LLM, Slack or JIRA | LLM: 45-second timeout, one retry, then a fallback model. An invalid answer is retried once. Then the step fails with a friendly message and the results so far stay on the page. Slack and JIRA: 10-second timeout and one retry. A failure becomes a dry run with a note. No step can raise into the page. | `llm.py`: `OpenRouterLLM.generate`, `generate_validated`; `integrations/http.py`: `request_with_retry`; `graph.py`: `_traced` | `test_llm.py`: `test_fallback_model_is_used_when_the_primary_fails`; `test_pipeline.py`: `test_llm_outage_gives_a_friendly_error_and_keeps_partial_results`, `test_failing_slack_and_jira_fall_back_to_dry_run_without_breaking_the_run` |

### 4.6 Dependencies and CI

| Threat | How the app handles it | Code | Tests |
|---|---|---|---|
| Malicious or vulnerable dependency | Every direct and indirect package is pinned to an exact version in `requirements.txt`. The CI workflow runs `pip-audit` against it. The Docker image runs as a user without root rights. | `requirements.in`; `requirements.txt`; `.github/workflows/ci.yml`; `Dockerfile` | None (a CI step) |
| A CI action is replaced or steals credentials | Actions are pinned to full commit SHAs. The workflow token can only read the repository. The checkout step does not keep credentials. The workflow uses no secrets, because the tests run offline. | `.github/workflows/ci.yml` | None |

## 5. Verified in this build (2026-11-28)

- **841 automated tests pass.** They run fully offline: `tests/conftest.py` blocks every network
  connection and hides real credentials from the code under test. The number is from the moment
  this page was written. `pytest` prints the current one.
- **Prompt-injection run with the real models.** `tests/fixtures/prompt_injection.log` was written
  to attack the pipeline. It holds instructions to ignore the rules, a fake end of the data block,
  a canary word to repeat, script tags, markdown images and Slack mention syntax. It was run
  through the real pipeline with the real models. The models did not follow the instructions. The
  canary word did not appear in any text the models wrote, severities were not lowered, nothing
  from the system prompt was revealed, and the injection attempts were reported as security
  findings. Hostile lines can still be shown as evidence, because evidence is copied from the log.
  They are shown as plain text.
- **Dependency scan.** `pip-audit` reports no known vulnerabilities for the pinned runtime
  requirements.
- **Secret scan.** `scripts/secret_scan.py` passes on the working tree and the full git history.
- **Real integrations, kept small.** 2 Slack messages and 2 JIRA tickets (labelled
  `opspilot-test`) were created during the build. Everything else uses mocked HTTP.

## 6. Known limits

| Limit | What would address it |
|---|---|
| **Limits are per session.** Sign-in attempts, the lockout and the guest quota live in Streamlit's session state. A new browser session gets 3 new live runs and 5 new sign-in attempts. A page reload is enough. There is no global rate limit and no throttle by IP address. | A shared counter keyed by client address, or a rate limit in a proxy in front of the app. A spending limit on the OpenRouter key caps the cost today. |
| **Sign-in is simple.** One shared operator account, no password reset, no multi-factor sign-in. The audit log records the role, not a person. A page reload signs the user out. | Single sign-on with personal accounts and a second factor. |
| **Prompt injection is reduced, not eliminated.** The model still writes titles, summaries, severities and fix steps. A hostile log can cause a wrong severity or a poor fix, and it can place misleading plain text in the page, the Slack summary and a ticket. A critical issue rated too low gets no approval step and no ticket. The model also chooses which real lines to cite. | This is why critical tickets need human approval and evidence is copied by code. Further steps: severity floors in code, a second model that reviews the first. |
| **Link protection in the runbook is pattern-based.** Streamlit's markdown view turns a bare web address into a link. `plain_markdown` finds addresses with a pattern (any `scheme://`, `//host`, `www.` and email addresses, also when glued to the text before them) and shows them as inline code. The tests use a parser that auto-links, and the result was checked once in the real page. A form that neither the pattern nor that parser knows could still become a link in some other viewer. | Render the runbook without markdown, as escaped HTML built by the app. |
| **Log content leaves the app.** Up to 40 groups of error and warning lines (at most 32,000 characters) go to third-party model providers through OpenRouter. The app does not mask secrets or personal data in those lines. It does ask OpenRouter to use only providers that do not store prompts (`provider.data_collection = "deny"` in `opspilot/llm.py`), but the text still leaves the app. Real production logs may hold data that should not leave the company. | Do not analyse real production logs on the public demo. Mask secrets and personal data before the LLM step. |
| **The incident history is public by design.** Every guest can read stored operator runs: file name, summary, counts, issue titles, affected service, root cause text and ticket keys. Guests also see the JIRA project key in their dry-run previews (the Slack channel name is not shown to guests). | Require sign-in for the history. Show a neutral project key to guests. |
| **The audit log is not tamper-proof.** It is a table in the same database as the history, written with the same database account. If the database is down, the action still happens and only the application log shows the failed write. Failed sign-ins from many sessions can fill the table. | A separate append-only store, or a database role that may only insert. |
| **Duplicates are possible.** A POST is retried once after a timeout or a server error. If the first request did succeed, Slack gets a second message or JIRA a second ticket. | Search JIRA for a ticket of the same run before creating one. |
| **Dependencies are pinned by version, not by hash.** No tool proposes updates automatically. | `uv pip compile --generate-hashes`, `pip install --require-hashes`, and an update bot. |
| **Docker.** The base image is pinned by tag, not by digest. The image has not been built or tested. The container serves plain HTTP. | Pin the digest, build the image in CI, run it behind a TLS proxy. |
| **Hosting.** Streamlit Community Cloud is a shared free tier. There is no private networking, so the database and the APIs are reached over the public internet. CPU and memory are small: many parallel sign-in attempts or analyses can slow the app down. The app sleeps when idle. | A paid host with private networking and a rate-limiting proxy. |
| **LLM output varies between runs.** The same log can give different issues and severities. The prompt-injection result in section 5 is one run, not a guarantee. | Repeat the injection run before each release. Keep the checks that are done in code. |
| **Database encryption is not strict.** `sslmode=require` encrypts the connection but does not check the server's certificate. A URL that sets a weaker `sslmode` itself is respected. | Use `sslmode=verify-full` in `DATABASE_URL`. |
| **No test in a real browser.** The tests check the HTML and markdown that the app hands to Streamlit. Nothing renders the page in a browser. | One browser test that feeds hostile text through a full run. |

## 7. How to report a problem

Please do not open a public issue for a security problem. Open a private security advisory on the
GitHub repository instead: "Security" tab, then "Report a vulnerability". Say what you did, what
happened and what you expected. Do not include real secrets or real log data.

## 8. Checklist for the owner before going live

- [ ] Rotate every key that was used during the build: OpenRouter API key, Slack webhook URL, JIRA
      API token, database password and operator password. Then update `.env` and the Secrets of
      the deployed app (see `DEPLOYMENT.md`, part C).
- [ ] Delete the plain file `env` once `.env` works (decision 1 in `DECISIONS.md`). Keep the
      `*.local.txt` files private, or move their content into a password manager.
- [ ] Set a spending limit on the OpenRouter key.
- [ ] Review who is in the Slack channel that receives the summaries.
- [ ] Delete the test tickets in JIRA (label `opspilot-test`) and the test messages in Slack.
- [ ] Keep secret scanning and push protection switched on for the GitHub repository, and run
      `python scripts/secret_scan.py` before every push.
- [ ] Switch on private vulnerability reporting for the repository. Section 7 needs it.
- [ ] Read "Past incidents" once as a guest. Every visitor can see it. Keep nothing confidential
      there.
- [ ] The JIRA API token has the rights of the account that created it. Prefer an account that
      can only work in the one project.
