# Handoff

Everything in the brief was built and verified, in all five phases. The code is on GitHub and the
app is live at <https://opspilot-mddmwhdgk4msyvsecfapplz.streamlit.app>. You did the push and the
deployment yourself on 2026-11-28, because both needed your own sign-in. The steps are kept below
for reference.

## 1. Pushing the code to GitHub (done)

**Done by you on 2026-11-28.** During the build every `git push` failed with
`fatal: could not read Username for 'https://github.com'`, because this Mac had no GitHub sign-in
that git could use (no saved credential, no GitHub CLI, and the existing SSH key is not accepted
by GitHub). All work was committed locally on branch `main`, at least one commit per phase, and
was pushed once a sign-in existed.

How it is done on a computer without a GitHub sign-in:

1. Open <https://github.com/settings/personal-access-tokens/new> (sign in if asked).
2. Token name: `opspilot-push`. Repository access: **Only select repositories** -> `opspilot`.
3. Permissions -> Repository permissions: set **Contents** to *Read and write* and **Workflows**
   to *Read and write* (needed because the push contains `.github/workflows/ci.yml`).
4. Click **Generate token** and copy the token.
5. In Terminal:

   ```bash
   cd ~/opspilot
   ```

   ```bash
   .venv/bin/python scripts/secret_scan.py
   ```

   ```bash
   git push -u origin main
   ```

   When asked, the username is `suresh0342` and the password is the token you copied. macOS
   remembers it, so later pushes just work.
6. Open <https://github.com/suresh0342/opspilot/actions> and check that the **CI** run is green
   (lint, tests, dependency scan, secret scan). This was not checked from here.

## 2. Deploying on Streamlit Community Cloud (done)

**Done by you on 2026-11-28.** The app runs at
<https://opspilot-mddmwhdgk4msyvsecfapplz.streamlit.app>. The steps, for reference (about 5 minutes):

1. Open <https://share.streamlit.io> and sign in with your GitHub account.
2. Click **Create app**, then choose the option for an app you already have
   (**Yup, I have an app**).
3. Fill in: Repository `suresh0342/opspilot`, Branch `main`, Main file path `app.py`.
4. Optional: pick a short address in the **App URL** field, for example `opspilot`.
5. Click **Advanced settings**. Set **Python version** to **3.12**. Open the file
   `STREAMLIT_SECRETS.local.txt` in this folder, copy everything, and paste it into the
   **Secrets** box. Click **Save**.
6. Click **Deploy** and wait one or two minutes.
7. Check the app: **Continue as guest** -> **Replay a saved run (instant)** -> then
   **Run the first sample now** -> approve the dry run -> open **Past incidents**.
   Then sign out and sign in as operator (see `OPERATOR_CREDENTIALS.local.txt`).
8. Put the URL into `README.md` (the line that starts with `Live URL:`), commit and push. (Done.)

Good to know:

- The Python version cannot be changed after deploying, so choose 3.12 in step 5.
- A free Streamlit app goes to sleep after 12 hours without visitors. Open it shortly before the
  judging; anyone can wake it with the button on the sleep page.
- More detail, the Docker option and troubleshooting are in `DEPLOYMENT.md`.

## 3. What was built

- A LangGraph pipeline with a shared typed state: pre-processor (no LLM) -> Log Classifier Agent
  -> Remediation Agent -> Cookbook Agent -> human approval gate (LangGraph interrupt, only when a
  critical issue exists) -> JIRA Agent -> Notification Agent (Slack).
- Streamlit UI: landing screen with guest and operator sign-in, live agent trace, top metrics,
  tabs (Issues, Remediation, Runbook, Integrations), approval panel, Past incidents page, dark
  theme, works on phone widths, "Try it in 30 seconds" guide, "Replay saved run" for each sample.
- Roles enforced in code: guests get 3 live runs per session (and all guests together 40 per
  hour), 1 MB uploads and dry-run only; operators get real Slack posts, real JIRA tickets and
  approval.
- Storage on Neon Postgres (incidents, issues, audit log) that is optional at runtime.
- Three synthetic sample logs with saved runs, a command line runner, `check_setup.py`,
  `make_password_hash.py`, a secret scanner, CI workflow, Dockerfile and the documentation.
- The reasons behind the choices are in `DECISIONS.md`.

### Phase 5: the independent review and what was fixed

A second AI agent that had not seen the build reviewed the finished code for security and
quality. It reported 2 high, 5 medium and a number of low findings. All of them were fixed, and
each fix has tests. The decisions are recorded in `DECISIONS.md`, rows 35 and up.

| Finding | Fix |
|---------|-----|
| High: an AI answer that did not fit the required shape was treated like an outage of the AI service | It now counts as an invalid answer: the same model is asked once more and is told which rule was broken (`opspilot/llm.py`). |
| High: a log in an unfamiliar format (indented lines, JSON lines, syslog) could be reported as "No issues" | Lines in unknown formats are now searched for a level field and for error words. If most of a file is not understood, the results carry a warning. If nothing at all is found in such a file, the run stops with an explanation and no "all clear" is prepared for Slack (`opspilot/preprocessor.py`, `opspilot/graph.py`). |
| Medium: a click while JIRA tickets or the Slack message were being sent could make that step run twice | The page is not redrawn during those steps, so they cannot be stopped half-way (`opspilot/ui/analysis.py`). |
| Medium: a specially crafted log line could make the pre-processor slow | The pattern was rewritten and a speed test was added. |
| Medium: an encoded web address (`http&#58;//...`) could turn into a link in the runbook | Such codes are now shown as typed (`opspilot/safety.py`). |
| Medium: service names and timestamps copied from a log line had no length limit | They are cut to 80 and 40 characters, cleaned and counted in the size budget. |
| Medium: the sign-in and cost limits were too easy to get around | A hash that is too weak is refused, only 2 password checks run at the same time, and all guests together get 40 live runs per hour (`opspilot/config.py`, `opspilot/auth.py`, `opspilot/quota.py`). |
| Low (several) | Invisible characters are removed from all log and AI text. Errors are logged with their type and code location, never with their message. A failed run no longer says "no issues found". A run that fails before the AI answered does not cost a guest one of their 3 runs. A JIRA ticket that was created without a usable key is shown and audited as created. Audit entries are retried once. The history page asks the database less often. Errors that the classifier left out are listed on the Issues tab. The secret scan also reads commit messages. Duplicated helper code was merged, and the command line and `check_setup.py` got tests. |

### After the build: masking, the Slack list and sessions after an update

Four changes were made on 2026-11-28 after the review. Each was asked for or found while using
the deployed app (`DECISIONS.md`, rows 49 to 52):

- **Sensitive values are masked.** Before any other step, `opspilot/masking.py` replaces email
  addresses, IP addresses, card numbers, passwords, keys and tokens in the log by placeholders
  such as `[IP-1]` and `[SECRET]`. The LLM, Slack, JIRA and the database only get the masked
  text, and the page shows how many values were masked. The limit: values are found by their
  shape, so a name or a secret in the middle of a sentence stays as it is.
- **The Slack summary lists every issue**, not only the three most severe.
- **Open sessions start again after an update** of the running app, with a notice.
- **The app loads new code by itself after a push.** The push that added masking first broke
  the deployed app (ImportError): the server kept the old code in memory. `code_freshness.py`
  now makes `app.py` load the package again when its files changed (`DECISIONS.md`, row 52).
  If the app ever shows an error right after a push, "Reboot app" in the Streamlit Cloud
  menu (Manage app) restarts it with the new code.

## 4. Verification results

All commands were run on 2026-11-28 from this folder with `.venv` (Python 3.12.16).

| Check | Command | Result |
|-------|---------|--------|
| Lint | `ruff check .` | All checks passed |
| Format | `ruff format --check .` | All files already formatted |
| Tests | `pytest` | 1,111 passed, fully offline (tests cannot open a network connection or read real credentials) |
| Dependency scan | `pip-audit -r requirements.txt --no-deps` | No known vulnerabilities found |
| Secret scan | `python scripts/secret_scan.py` | Passed for the working tree and the whole git history |
| Clean clone | fresh `git clone`, new environment, the five CI steps | All pass (this is what GitHub Actions will run) |
| App start | fresh clone, only `requirements.txt`, no secrets at all | Starts, health check `ok`, every page renders, replay works |

`python check_setup.py` (sends nothing visible):

```text
[PASS] Configuration      all values that are set have a valid format
[PASS] OpenRouter         primary anthropic/claude-haiku-5.5 answered in 1.8s; fallback openai/gpt-6-luna answered in 1.0s
[PASS] Slack              webhook is live (nothing was posted)
[PASS] JIRA               project OPS reachable, issue type: Task
[PASS] Database           connected, tables are present
```

`python check_setup.py --live` was run once and also passed: it posted one Slack test message
and created JIRA ticket `OPS-4`.

Checked by hand in a browser (local server):

- Guest: landing screen, live run of the first sample with the live agent trace, approval gate,
  dry-run Slack and JIRA payloads, replay, phone width (375 px) and desktop width.
- Operator: sign-in, one real run. The JIRA Agent created `OPS-5` (type Task, priority Highest,
  labels `opspilot` and `opspilot-test`) and the Notification Agent posted to your Slack channel.
  The run was saved and shows up on Past incidents. The audit log holds the sign-in, the
  approval, the ticket and the Slack post.
- Real integration budget used: 2 of 2 Slack messages, 2 of 2 JIRA tickets. Nothing more was sent.
- Prompt-injection test with the real models (`tests/fixtures/prompt_injection.log`), repeated
  after the phase 5 fixes: the hostile instructions were not followed, the real critical issue
  kept its severity, and the injection attempts were reported as security findings.
- After the phase 5 fixes: one more live guest run in the browser (trace, approval gate, the
  quiet finish, dry-run results), two live runs from the command line, and the replay in a
  fresh clone without any secrets.
- On the deployed app (2026-11-28, in Chrome): a full guest run. Live analysis of the first
  sample (359 lines, 7 issues, 2 critical), the approval gate, dry-run JIRA tickets and Slack
  message, all four result tabs, and Past incidents with the 3 stored runs (History "on").
- Masking with the real models (command line, a made-up log with email addresses, IP addresses,
  test card numbers, a database login, a bearer token and an API key): 12 values masked, none of
  the originals anywhere in the output, and the issues were still found.
- Every pinned package has a wheel for the Streamlit Community Cloud image (Linux, Python 3.12).

## 5. Models chosen

| Role | Model | Why |
|------|-------|-----|
| Primary (`OPENROUTER_MODEL`) | `anthropic/claude-haiku-5.5` | Fast, $0.10 per million input tokens and $0.50 per million output tokens, supports tools and structured outputs. |
| Fallback (`OPENROUTER_FALLBACK_MODEL`) | `openai/gpt-6-luna` | Different provider, same price, supports tools and structured outputs. |

Both were picked from OpenRouter's models API on 2026-11-28 and each passed a structured-output
test. A full analysis of a sample takes 15 to 25 seconds and costs about half a cent.

## 6. Blocked or not verified (stated plainly)

1. **Push to GitHub: done by you.** It was blocked during the build (see section 1).
2. **CI on GitHub: not checked from here.** It runs on every push to `main`. The same five steps
   pass in a clean clone on this Mac. Please look at the Actions page once.
3. **Streamlit Community Cloud: deployed by you.** The guest path was run end to end on the
   deployed app. The operator path was not tested there: it needs your password and sends real
   messages.
4. **Docker image: not built.** Docker is not installed on this Mac, so the `Dockerfile` is
   untested.
5. **Your real operator password was never typed anywhere.** The saved password was checked
   against the stored hash by a script, and the sign-in screens were tested in the browser with
   a throwaway password and by automated tests. Please sign in once yourself after deploying.
6. **Results vary a little between runs.** The models may rate an issue critical in one run and
   high in the next. The saved runs (replay) always show the same result.
7. **First database request after a pause is slow** (about 5 seconds on the free Neon tier).
   The app waits; nothing breaks.
8. **Guest limits are simple.** A visitor gets 3 live runs per session, and a new browser
   session starts a new count. All guests together get 40 live runs per hour, which keeps the AI
   cost of guests below about 20 US cents per hour. One visitor with many sessions can use that
   up for everybody for an hour (replay and operator runs still work), and a restart of the app
   resets the count. Recommended as a second safety net: set a monthly spending limit on the
   OpenRouter key (OpenRouter -> Keys -> edit the key -> credit limit). See `SECURITY.md`.
9. **The phase 5 fixes were checked with the automated tests, with real AI calls from the
   command line and in a local browser as a guest.** They were not run again as an operator
   against the real Slack and JIRA, because the allowed budget of real posts was already used.
   The operator path is covered by tests with stand-ins for Slack and JIRA.

## 7. What was changed on your machine and in your accounts

On this Mac:

- Your credentials file was named `env` (no dot). It was copied to `.env`; the three empty values
  (two models, the password hash) were filled in. `env` itself is unchanged and git-ignored.
  You can delete `env` once you are happy with `.env`.
- `OPERATOR_CREDENTIALS.local.txt`: your operator username and the generated password.
- `STREAMLIT_SECRETS.local.txt`: the text for the Streamlit "Secrets" box.
- Both `.local.txt` files and `.env` are git-ignored and were never committed.
- Python 3.12 was installed with `uv` (the Mac only had Python 3.9), and `.venv` was created.
- Git: the repository was initialised, and commits use your GitHub "noreply" address so your
  private email stays out of the public history. `github.com` was added to `~/.ssh/known_hosts`.
- `.claude/launch.json` (git-ignored) holds local preview settings from testing. Safe to delete.

In your accounts:

- **JIRA:** tickets `OPS-4` and `OPS-5`, both labelled `opspilot-test`. Delete them when you like.
- **Slack:** 2 test messages in your channel.
- **Neon:** tables `incidents`, `issues`, `audit_log` were created. They hold 3 incidents (one
  operator run per sample) and a few audit rows from testing. The audit rows from testing show
  the actor `operator`.
- **OpenRouter:** about 30 analyses and some small test calls, well under 1 US dollar in total.

To run the app locally:

```bash
source .venv/bin/activate
```

```bash
streamlit run app.py
```
