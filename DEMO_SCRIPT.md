# Demo script (3 minutes)

A script for the demo video. It shows the whole flow twice: once as a guest (dry run) and once as
the operator (real Slack message, real JIRA ticket). Button and tab names are written exactly as
the app shows them.

Two things to know before you plan the takes:

- A live analysis takes about 20 seconds. The script uses that time to explain the agents.
- The numbers of issues change a little between live runs, because the AI model does not give
  exactly the same answer twice. Say the numbers you see, not the ones you practised.

## Before recording

- [ ] Open the app a few minutes before, so it is awake. A sleeping app shows the button
      **Yes, get this app back up!**.
- [ ] Sign in once as operator to check the password, then sign out. The sign-in details are in
      `OPERATOR_CREDENTIALS.local.txt`. Never show that file.
- [ ] Reload the page before the take. The side panel then says "3 of 3 live analyses left".
- [ ] Open the Slack channel and the JIRA board in two other browser tabs.
- [ ] Decide whether a real ticket is created on camera. A live run as operator always posts a
      real Slack summary, and each approved issue becomes a real ticket. Tickets made from the
      bundled samples get the label `opspilot-test`, so they are easy to find and delete.
- [ ] Do one practice run of both samples. Do not click while the three AI agents are working:
      a click restarts the agent that was running, which costs time. Nothing is ever sent twice.
      After the approval the app shows "Finishing the run ..." for a moment while the tickets and
      the Slack message go out.
- [ ] Check what you will say at the end: run `.venv/bin/pytest` for the exact test count (1,020
      when this script was written), and check on GitHub that the latest CI run is green.
- [ ] Close other tabs and hide the bookmarks bar. Never show `.env`, a `*.local.txt` file or the
      Secrets box. The username field shows what you type: cut that second if it should stay
      private.

## The script

| Time | On screen | Say |
|---|---|---|
| 0:00-0:10 | The landing screen. Point at the two cards: **Continue as guest** and **Operator sign-in**. | "This is OpsPilot. It turns an ops log into a fix plan. Guests can try everything as a dry run. The operator sends real messages and tickets." |
| 0:10-0:20 | Click **Continue as guest**. In the side panel, **Sample log** already shows **Integration platform outage**. Click **Run analysis**. | "I continue as guest, keep the first sample, an integration platform outage, and press Run." |
| 0:20-0:45 | Do not click. Watch **Live agent trace**: Pre-processor, Log Classifier Agent, Remediation Agent, Cookbook Agent turn to "done" one by one. | "This runs live. Step one is plain code: it masks sensitive values such as IP addresses and passwords, and it groups repeated errors, so the model sees a few masked groups, not the whole file. Then three AI agents work in turn. One classifies the issues. One proposes a root cause and fix steps. One writes a runbook. Each answer must match a strict schema. Evidence lines are copied by code, so the model cannot invent them." |
| 0:45-0:58 | The run stops at **Approval needed** (badge "human in the loop"). Leave the boxes ticked. Click **Approve selected (dry run)**. | "Critical issues were found, so the run pauses here. A human decides which ones become tickets. I am a guest, so approving only shows the ticket that would be created. Nothing is sent." |
| 0:58-1:12 | Tab **Issues**. Click one pill under **Filter by severity**, then click it again. Open one **Evidence** box. | "Issues are sorted by severity and I can filter them. Each one shows real lines from the log as evidence, with a count and the first and last time." |
| 1:12-1:22 | Tab **Remediation**. Show one card: root cause hypothesis, fix steps, confidence bar. | "For each issue: the likely root cause, concrete fix steps and a confidence value." |
| 1:22-1:32 | Tab **Runbook**. Scroll the checklist. Click **Download runbook (.md)**. | "One runbook for the whole incident, as a checklist. It downloads as a markdown file." |
| 1:32-1:46 | Tab **Integrations**. Show the "dry run" badges and the open **Exact Slack payload**. Open one **Exact JIRA payload**. | "This is exactly what would go to Slack and JIRA. Both are marked dry run. The role check sits inside the functions that make the calls, so a guest can never send anything." |
| 1:46-1:58 | Click **Sign out**. Type the operator username and password. Click **Sign in**. | "Now I sign in as the operator. The password is stored as an argon2 hash. Five wrong attempts lock the form." |
| 1:58-2:22 | In **Sample log** choose **Kubernetes and nginx incident**. Click **Run analysis**. While it runs, point at the side panel: Slack "live", JIRA "live", History "on". | "Same pipeline, another log: a crash loop, 502 errors and disk pressure. For the operator, Slack and JIRA are live. If the first model fails or is slow, a second model from another provider takes over. If everything fails, the saved replay still works." |
| 2:22-2:38 | **Approval needed** again. Untick all boxes but one. Click **Approve selected**. When the trace is done, open **Integrations**: the ticket key, the badge "sent" and the button that opens the ticket in JIRA. Switch to the JIRA tab, then to the Slack tab. | "As operator the approval is real. I approve one issue and leave the others. Here is the real ticket key. This is the ticket in JIRA, and this is the summary in Slack with a link to it." |
| 2:38-2:48 | Back in the app. Side panel: **Past incidents**. Set **Severity** to "critical". Change **Sort by date**. Switch on **Show issues** for the newest run. | "Operator runs are stored. I can filter by severity and sort by date, and the list is paged, ten runs per page. Guests can read this page, but guest runs are never stored." |
| 2:48-3:00 | The repository on GitHub: the CI run, then `SECURITY.md`. | "Quality: about 1,100 automated tests, all offline. CI runs lint, tests, a dependency scan and a secret scan. SECURITY.md has the threat model, the prompt-injection handling and the known limits." |

Notes:

- The page control under the list of past incidents appears only when more than 10 runs are
  stored. With fewer, the line above the list reads "N incident(s), page 1 of 1".
- The timing is tight. Record the guest part and the operator part as two takes. You may shorten
  the waiting in editing, but keep the trace visible so it is clear that the run is real.
- If you run over, shorten the Remediation and Runbook rows to one sentence each.

## Plan B

- **The live run is slow or fails.** The app then says "The AI service did not respond." Click
  **Replay saved run** in the side panel. It plays a recorded run of the selected sample. It needs
  no AI call and no guest quota, and nothing is sent or stored. Say that it is a recording.
- **A replay does not stop for approval.** It shows the decision that was recorded. The approval
  click and a real ticket can only be shown in a live run.
- **The path without approval.** Choose the sample **Mostly healthy system**. It has warnings only,
  so "Human approval gate" and "JIRA Agent" are marked "skipped".
- **No live run as operator is possible.** Open **Past incidents** and switch on **Show issues**
  for a stored run. A run that created a ticket shows the ticket key next to the issue. Then show
  that ticket in the JIRA tab and the earlier summary in the Slack tab.
- **Slack or JIRA fails during the operator run.** The Integrations tab then shows "dry run" with
  the reason. Say so and go on. The run still finishes.
- **A live run finds no critical issue.** Then there is no approval step. Run the sample again or
  use the replay.
- **"The shared limit for live guest analyses is used up for the moment."** All guests together
  get 40 live runs per hour. Use the replay for the guest part, or sign in as operator.

## Four likely questions

**How do you handle prompt injection?**
"Log text reaches the model only as data inside a marked block, every answer must match a strict
schema, and the Slack and JIRA steps are plain code, so the model can be misled about wording or
severity but can never decide to send anything."

**What stops a guest, or the AI, from creating real tickets?**
"Only critical issues can become tickets, each one needs an operator's approval, and the role is
checked inside the functions that call Slack and JIRA, so a guest always gets a dry run."

**What happens when the AI service, Slack, JIRA or the database is down?**
"Calls to the AI service, Slack and JIRA have a timeout and one retry, the AI call falls back to a
second model from another provider, the app runs without the database, a failed step shows a clear
message and keeps the results so far, and the saved replay needs no outside service at all."

**What if I upload a log in a format the app does not know?**
"Lines in an unknown format are still searched for a level field and for error words. If most of
the file is not understood, the results carry a warning. If nothing at all is found in such a
file, the run stops and says so. The app never reports a healthy system for a file it could not
read."
