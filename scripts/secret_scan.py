"""Scan the working tree and the whole git history for secrets.

Run this before every push (CI runs it too)::

    python scripts/secret_scan.py

It checks four things:

1. The local secret files (``.env`` and friends) are ignored by git and not tracked.
2. No file that git would commit contains a secret.
3. No commit in the history ever added a secret.
4. No commit message in the history contains a secret.

A "secret" is either text that looks like a credential (API keys, webhook
URLs, tokens, password hashes, database URLs with a password) or, when a local
``.env`` exists, any of the actual private values stored in it.

Found values are never printed: only where they are and what kind they are.
The exit code is 1 when anything is found, so a push script or CI job stops.
"""

import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parent.parent

# Local files that hold secrets. They must be ignored by git and never tracked.
LOCAL_SECRET_FILES = (
    ".env",
    "env",
    "OPERATOR_CREDENTIALS.local.txt",
    "STREAMLIT_SECRETS.local.txt",
    ".streamlit/secrets.toml",
)

# Keys in .env whose values must never appear in the repository. The JIRA
# email and site address are not credentials, but they are private details.
PRIVATE_ENV_KEYS = (
    "OPENROUTER_API_KEY",
    "SLACK_WEBHOOK_URL",
    "JIRA_API_TOKEN",
    "JIRA_EMAIL",
    "JIRA_BASE_URL",
    "OPERATOR_PASSWORD_HASH",
    "DATABASE_URL",
)

# Text that looks like a real credential. The patterns are strict enough that
# the obviously fake values used in tests and docs do not match.
SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "OpenRouter API key": re.compile(r"sk-or-v1-[a-f0-9]{32,}"),
    "OpenAI-style API key": re.compile(r"\bsk-[A-Za-z0-9]{32,}"),
    "Slack webhook URL": re.compile(
        r"hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}"
    ),
    "Atlassian API token": re.compile(r"ATATT3[A-Za-z0-9_\-=]{20,}"),
    "argon2 password hash": re.compile(
        r"\$argon2id\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]{20,}\$[A-Za-z0-9+/]{40,}"
    ),
    "private key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}"),
    "AWS access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
}

# A database URL with a password. Hosts used in tests and docs are skipped.
DATABASE_URL_WITH_PASSWORD = re.compile(
    r"postgres(?:ql)?(?:\+\w+)?://[^:/\s]+:[^@\s]{4,}@(?P<host>[\w.-]+)"
)
# The hosts that tests and docs use: these two names exactly, and every name
# under an ending that is reserved for examples and never leads to a real
# server. The endings start with a dot, so "prod-dbhost" is not a placeholder
# just because its last letters are "host".
PLACEHOLDER_HOSTS = frozenset({"localhost", "host"})
PLACEHOLDER_HOST_ENDINGS = (".example", ".test", ".invalid", ".localhost")

# How many characters of a commit id are shown in a finding.
SHORT_SHA_LENGTH = 10


class GitError(Exception):
    """A git command failed, so its output cannot be trusted."""


def run_git(*args: str) -> str:
    """Run a git command in the repository and return its output.

    Raises:
        GitError: git ended with an error. Without this check a failed
            ``git log`` would look like a history without secrets.
    """
    try:
        completed = subprocess.run(  # noqa: S603 - fixed command, no user input
            ["git", *args],  # noqa: S607
            cwd=ROOT,
            capture_output=True,
            text=True,
            errors="replace",
            check=False,
        )
    except OSError:  # git is not installed or cannot be started
        raise GitError(f"git {args[0]} could not be started") from None
    if completed.returncode != 0:
        raise GitError(f"git {args[0]} failed with exit code {completed.returncode}")
    return completed.stdout


def load_private_values() -> dict[str, str]:
    """Return {value: description} for the private values found in local files."""
    values: dict[str, str] = {}
    env_path = ROOT / ".env"
    if env_path.exists():
        env = dotenv_values(env_path)
        for key in PRIVATE_ENV_KEYS:
            value = (env.get(key) or "").strip()
            if len(value) >= 8:
                values[value] = f"value of {key}"
        database_password = urlsplit(env.get("DATABASE_URL") or "").password
        if database_password and len(database_password) >= 8:
            values[database_password] = "database password"
    credentials = ROOT / "OPERATOR_CREDENTIALS.local.txt"
    if credentials.exists():
        for line in credentials.read_text().splitlines():
            if line.startswith("Password: ") and len(line) > 18:
                values[line.removeprefix("Password: ").strip()] = "operator password"
    return values


def is_placeholder_host(host: str) -> bool:
    """Return True for a host name that only tests and docs use."""
    host = host.lower()  # host names ignore upper and lower case
    return host in PLACEHOLDER_HOSTS or host.endswith(PLACEHOLDER_HOST_ENDINGS)


def findings_in_line(line: str, private_values: dict[str, str]) -> list[str]:
    """Return the kinds of secret found in one line of text (empty when clean)."""
    kinds = [kind for kind, pattern in SECRET_PATTERNS.items() if pattern.search(line)]
    # Every database URL in the line is looked at, so a placeholder URL cannot
    # hide a real one that follows it.
    database_hosts = [match.group("host") for match in DATABASE_URL_WITH_PASSWORD.finditer(line)]
    if not all(is_placeholder_host(host) for host in database_hosts):
        kinds.append("database URL with a password")
    kinds += [description for value, description in private_values.items() if value in line]
    return kinds


def check_local_files_are_ignored() -> list[str]:
    """Make sure the local secret files are ignored by git and not tracked."""
    problems = []
    tracked = set(run_git("ls-files").splitlines())
    for name in LOCAL_SECRET_FILES:
        if name in tracked:
            problems.append(f"{name} is tracked by git (it must never be committed)")
        ignored = subprocess.run(  # noqa: S603 - fixed command, no user input
            ["git", "check-ignore", "-q", name],  # noqa: S607
            cwd=ROOT,
            check=False,
        )
        if ignored.returncode != 0:
            problems.append(f"{name} is not covered by .gitignore")
    return problems


def scan_working_tree(private_values: dict[str, str]) -> list[str]:
    """Scan every file git would commit (tracked files and new, non-ignored files)."""
    problems = []
    listing = run_git("ls-files", "--cached", "--others", "--exclude-standard")
    for name in sorted(set(listing.splitlines())):
        path = ROOT / name
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for number, line in enumerate(text.splitlines(), start=1):
            for kind in findings_in_line(line, private_values):
                problems.append(f"{name}:{number}: looks like a {kind}")
    return problems


def scan_history(private_values: dict[str, str]) -> list[str]:
    """Scan every line that any commit on any branch ever added."""
    problems = []
    commit = filename = "?"
    # True between the "diff --git" line of a file and its first "@@" line. Only
    # there a line that starts with "+++ " names the file. Further down, the
    # same start means an added line whose own text begins with "++ ".
    in_file_header = False
    # "-m" also shows what a merge commit changed. git leaves that out by default.
    log = run_git("log", "--all", "-p", "-m", "--unified=0", "--no-color", "--no-ext-diff")
    for line in log.splitlines():
        if line.startswith("commit "):
            commit = line.split()[1][:SHORT_SHA_LENGTH]
        elif line.startswith("diff --git "):
            in_file_header = True
        elif line.startswith("@@"):
            in_file_header = False
        elif in_file_header and line.startswith("+++ "):
            filename = line[4:].removeprefix("b/")
        elif line.startswith("+"):
            for kind in findings_in_line(line, private_values):
                problems.append(f"commit {commit}, {filename}: looks like a {kind}")
    return problems


def scan_commit_messages(private_values: dict[str, str]) -> list[str]:
    """Scan the message of every commit on any branch."""
    problems = []
    # For each commit git prints its id (%H), a line break (%n) and the whole
    # message (%B). "-z" puts a NUL character after each commit. A message
    # cannot contain one, so no message text can pass for the start of a commit.
    log = run_git("log", "--all", "-z", "--format=%H%n%B")
    for entry in log.split("\0"):
        commit, _, message = entry.partition("\n")
        short_sha = commit[:SHORT_SHA_LENGTH]
        for line in message.splitlines():
            for kind in findings_in_line(line, private_values):
                problems.append(f"commit {short_sha}, message: looks like a {kind}")
    return problems


def main() -> int:
    """Run all checks and print a short report. Returns the process exit code."""
    private_values = load_private_values()
    source = "patterns and local private values" if private_values else "patterns only"
    try:
        problems = (
            check_local_files_are_ignored()
            + scan_working_tree(private_values)
            + scan_history(private_values)
            + scan_commit_messages(private_values)
        )
    except GitError as error:
        # Without git's answer nothing is known, so this is a failure, not a pass.
        print(f"SECRET SCAN FAILED: {error}. Nothing could be checked. Do not push.")
        return 1
    if problems:
        print(f"SECRET SCAN FAILED ({len(problems)} finding(s)). Do not push.")
        for problem in sorted(set(problems)):
            print(f"  - {problem}")
        return 1
    print(f"Secret scan passed: working tree and git history are clean ({source}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
