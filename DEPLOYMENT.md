# Deployment

There are two ways to run OpsPilot for other people.

- **Part A: Streamlit Community Cloud.** Free hosting, deployed straight from the GitHub
  repository. This is the main way and takes about 5 minutes.
- **Part B: Docker.** A container image as a second option. It has not been built or tested yet.
- **Part C: Operations.** Secrets, the operator password, the database, checks, troubleshooting.

Commands are shown as `python ...`. On the build machine, use the project's own Python: run
`source .venv/bin/activate` once per terminal window, or type `.venv/bin/python` instead of
`python`. Run every command in the project folder.

## Before you start

1. **The code must be on GitHub** (`suresh0342/opspilot`, branch `main`). `HANDOFF.md` describes
   the push. Run `python scripts/secret_scan.py` before every push.
2. **The database tables must exist.** `python -m opspilot.storage.migrate` creates them. This was
   already done for the Neon database used during the build.
3. **Have the settings ready.** `STREAMLIT_SECRETS.local.txt` in the project folder holds the exact
   text for the Secrets box in step 6. The file is git-ignored. Never commit it and never show it
   on screen.

The key names are the same everywhere; `.env.example` lists all twelve. Every feature is optional.
If a value is missing or has the wrong format, only that feature is switched off and the app still
starts (`opspilot/config.py`).

| Settings | Used for | If missing or invalid |
|---|---|---|
| `OPENROUTER_API_KEY`, `OPENROUTER_MODEL` | Live analysis | Live runs are disabled. Replay still works. |
| `OPENROUTER_FALLBACK_MODEL` | A second model when the first one fails | There is no fallback. |
| `SLACK_WEBHOOK_URL` | The Slack summary of an operator run | Slack stays a dry run. |
| `SLACK_CHANNEL_NAME` | The channel name shown in the app (display only) | No channel name is shown. |
| `JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`, `JIRA_PROJECT_KEY` | Tickets for approved critical issues | JIRA stays a dry run. All four are needed. |
| `OPERATOR_USERNAME`, `OPERATOR_PASSWORD_HASH` | Operator sign-in | Only guests can use the app. |
| `DATABASE_URL` | "Past incidents" and the audit log | No history. Analysis still works. |

## Part A: Streamlit Community Cloud

1. Open <https://share.streamlit.io> and sign in with your GitHub account. Deploying from a public
   repository needs no extra GitHub permissions.
2. Click **Create app**.
3. Choose the option for an app you already have: **Yup, I have an app**.
4. Fill in the form: Repository `suresh0342/opspilot`, Branch `main`, Main file path `app.py`.
5. Optional: choose a custom subdomain in the **App URL** field.
6. Click **Advanced settings**.
   - In the **Python version** list choose **3.12**.
   - Paste the content of `STREAMLIT_SECRETS.local.txt` into the **Secrets** field.
   - Click **Save**.
7. Click **Deploy**. Community Cloud installs `requirements.txt` from the repository root (with uv,
   falling back to pip) and runs `streamlit run app.py` from the repository root. It also applies
   `.streamlit/config.toml`. This takes a few minutes.
8. Open the URL and work through "After deploying" below.

The Secrets field uses the TOML format: one `KEY = "value"` line per setting, with the same key
names as in `.env.example`. Put the lines at the top of the field, not under a `[section]` title.
The text has this shape (placeholders, not real values):

```toml
OPENROUTER_API_KEY = "<your-openrouter-api-key>"
OPENROUTER_MODEL = "<provider/model-name>"
OPENROUTER_FALLBACK_MODEL = "<provider/model-name>"
SLACK_WEBHOOK_URL = "<your-slack-webhook-url>"
SLACK_CHANNEL_NAME = "<your-channel-name>"
JIRA_BASE_URL = "https://<your-site>.atlassian.net"
JIRA_EMAIL = "<your-jira-account-email>"
JIRA_API_TOKEN = "<your-jira-api-token>"
JIRA_PROJECT_KEY = "<YOUR-PROJECT-KEY>"
OPERATOR_USERNAME = "<your-operator-username>"
OPERATOR_PASSWORD_HASH = '<hash printed by make_password_hash.py>'
DATABASE_URL = "<your-database-url>"
```

Good to know:

- **The Python version cannot be changed after deployment.** To change it, delete the app and
  deploy it again. So choose 3.12 in step 6.
- **The app sleeps.** An app without traffic for 12 hours goes to sleep. A visitor then sees a
  message and the button **Yes, get this app back up!**. The app starts again in under a minute.
  Open it shortly before a demo.
- **Nothing is compiled.** Every pinned runtime package was checked to have a ready-made wheel for
  Linux x86_64, Python 3.12 and glibc 2.31 (the Community Cloud image is Debian 11).
- **A push updates the app.** After the first deployment, Community Cloud picks up new commits on
  `main` by itself.

### After deploying

1. Open the URL.
2. Click **Continue as guest**.
3. Click **Replay a saved run (instant)**. The trace plays and four result tabs appear. This needs
   no AI call, no Slack, no JIRA and no database.
4. Run one live sample: click **Run analysis** in the side panel and wait about 20 seconds. If the
   run stops at "Approval needed", click **Approve selected (dry run)**. This proves that the
   OpenRouter key and the first model work.
5. Click **Sign out**, then sign in as operator. The side panel should now show Slack "live", JIRA
   "live" and History "on". Careful: a live run as operator posts a real Slack message, and each
   approved issue becomes a real JIRA ticket.
6. Open **Past incidents** in the side panel. The first request after the database has been idle
   can take a few seconds.

## Part B: Docker

**Not tested.** Docker is not installed on the build machine, so the image has never been built.
Treat the `Dockerfile` as a starting point and expect to fix small things.

```bash
docker build -t opspilot .
docker run --rm -p 8501:8501 --env-file .env opspilot
```

Then open <http://localhost:8501>.

- **What is in the image:** `python:3.12-slim`, the pinned `requirements.txt`, `app.py`,
  `.streamlit/config.toml`, `opspilot/`, `samples/` and `saved_runs/`. It runs as the user
  `appuser`, not as root, and has a health check.
- **Secrets stay outside.** `.dockerignore` keeps `.env`, `env` and `*.local.txt` out of the build.
  The settings are passed in when the container starts, with `--env-file` or `-e`.
- **Quotes in the env file.** Docker reads plain `KEY=value` lines and does not remove quotes. A
  line such as `OPERATOR_PASSWORD_HASH='...'` therefore arrives with its quotes. That is fine:
  `opspilot/config.py` removes one pair of matching quotes around a value (`_strip_quotes`).
- **Plain HTTP.** The container serves HTTP on port 8501. For anything public, put a proxy with
  HTTPS in front of it. Use `-p 127.0.0.1:8501:8501` to reach it from your own machine only.
- **Database.** For a database on another machine the app asks for an encrypted connection: it
  adds `sslmode=require` unless the URL sets `sslmode` itself (`opspilot/storage/db.py`).
- **Processor type.** The wheel check above was made for x86_64. On a Mac with Apple silicon,
  Docker builds for arm64 unless you add `--platform linux/amd64`. That case was not checked.
- **Not in the image:** `check_setup.py`, `make_password_hash.py`, `scripts/` and `tests/`. Run
  those from the project folder. The migration is part of the `opspilot` package, so this should
  work: `docker run --rm --env-file .env opspilot python -m opspilot.storage.migrate`.

## Part C: Operations

### Where settings come from

`opspilot/config.py` reads each setting from the first place that has it: a real environment
variable, then the `.env` file in the project folder, then Streamlit secrets (the Secrets box on
Community Cloud). Settings are read once when the server starts. The command line tools
(`check_setup.py`, `run_cli.py`, the migration) read the first two only.

### Updating secrets

- **Community Cloud:** on <https://share.streamlit.io>, open the menu next to the app and click
  **Settings**. Go to the **Secrets** tab, edit the text and click **Save**. The app restarts
  with the new values.
- **Local or Docker:** edit `.env`, then start the app or the container again.

Keep `.env` and the Secrets box identical. `check_setup.py` only sees `.env`.

### Changing the operator password

1. Run `python make_password_hash.py`.
2. Type the new password twice. Nothing is shown while you type. It needs 12 to 256 characters.
3. The script prints a salted argon2id hash in two forms: a line for `.env` and a line for the
   Secrets box. Copy each line to its place, with the single quotes.
4. Restart the app (saving the Secrets does this on Community Cloud) and sign in once to test.

The password itself is stored nowhere, so there is no reset: a lost password means a new hash.

### Running the migration

`python -m opspilot.storage.migrate` creates the tables `incidents`, `issues` and `audit_log`. It
reads `DATABASE_URL` from `.env`, so run it on your own machine against the same database the
deployed app uses. It is safe to repeat. It only creates what is missing and cannot change a table
that already exists.

### Checking the setup

`python check_setup.py` prints one PASS or FAIL line for each of Configuration, OpenRouter, Slack,
JIRA and Database. It sends nothing visible:

- OpenRouter: one very small request to each model. This costs a tiny amount.
- Slack: an empty message, which a live webhook rejects without posting anything.
- JIRA: reads the account and the issue types of the project. Nothing is created.
- Database: connects and checks that the tables exist.

`python check_setup.py --live` also posts one real Slack message and creates one real JIRA ticket
labelled `opspilot-test`. Use it only on purpose.

### Logs

The app writes one JSON object per line: the time, a level, an event name and a few small facts.
Secrets are masked and log file content is never written. On Community Cloud, open the app and
click **Manage app** in the lower-right corner. With Docker, the lines appear in the terminal
that runs the container.

### When something fails

| What you see | Likely cause | What to do |
|---|---|---|
| A sleep message and **Yes, get this app back up!** | No visitors for 12 hours | Click the button and wait. |
| An error page that names `ImportError`, right after a push | The server still holds the old code in memory. `code_freshness.py` normally prevents this. | Reload the page once. If the error stays, open **Manage app** and choose **Reboot app**. |
| The deployment stops while installing packages | A package cannot be installed, often because another Python version was chosen | Read the log under **Manage app**. If the version is wrong, delete the app and deploy it again with Python 3.12. |
| "Live analysis is not configured. ..." | `OPENROUTER_API_KEY` or `OPENROUTER_MODEL` is missing or invalid | Fix the Secrets. A model name looks like `provider/model-name`. |
| "The shared limit for live guest analyses is used up for the moment. ..." | All guests together started 40 live analyses within the last hour | Use **Replay saved run**, sign in as operator, or wait. The limit is `GUEST_RUNS_PER_HOUR` in `opspilot/quota.py`. A restart of the app resets the count. |
| "OpsPilot does not recognise the format of this file ..." | The uploaded file has no lines that OpsPilot can read as log lines, and no error words | Upload a log whose lines carry a level such as ERROR or WARN, or an nginx or Kubernetes log. The bundled samples show the expected formats. |
| "The AI service did not respond. ..." | OpenRouter or both models did not answer, or the key is invalid or out of credit | Run `python check_setup.py`. Use **Replay saved run** in the meantime. |
| "The AI returned an answer that could not be validated. ..." | The model broke the output rules twice | Run the analysis again. |
| "Operator sign-in is not set up for this app. ..." | `OPERATOR_USERNAME` or `OPERATOR_PASSWORD_HASH` is missing or invalid. A hash that was not made with `make_password_hash.py` can be refused as too weak. | Create a new hash (see above). Keep the quotes around it. |
| "Too many failed attempts. ..." | Five wrong sign-ins in this browser session | Wait 5 minutes. |
| The side panel shows Slack or JIRA "dry run" for the operator | A value is missing or failed its format check | Run `python check_setup.py`. The Configuration line names the key. |
| A note such as "Slack did not accept the message (HTTP 404)." or "JIRA did not create the ticket (HTTP 401)." | The service refused the call | Slack 403 or 404: the webhook is gone, create a new one. JIRA 401 or 403: check the email, the token and the project rights. |
| The side panel shows History "off" | `DATABASE_URL` is missing or is not a PostgreSQL URL | Fix the Secrets. |
| "The incident history is not available right now. ..." | The database did not answer, or the tables are missing | Try again after a few seconds. Then run `python check_setup.py` and the migration. |
| "Something went wrong on our side. Please reload the page and try again." | An unexpected error | Reload. Look for the event `page_crashed` in the log. It names the error type and the place in the code. |
