"""Scan the working tree and the whole git history for secrets.

Run this before every push (CI runs it too)::

    python scripts/secret_scan.py

It checks three things:

1. The local secret files (``.env`` and friends) are ignored by git and not tracked.
2. No file that git would commit contains a secret.
3. No commit in the history ever added a secret.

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
PLACEHOLDER_HOST_ENDINGS = (".example", ".test", ".invalid", "localhost", "host")


def run_git(*args: str) -> str:
    """Run a git command in the repository and return its output."""
    completed = subprocess.run(  # noqa: S603 - fixed command, no user input
        ["git", *args],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
    )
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


def findings_in_line(line: str, private_values: dict[str, str]) -> list[str]:
    """Return the kinds of secret found in one line of text (empty when clean)."""
    kinds = [kind for kind, pattern in SECRET_PATTERNS.items() if pattern.search(line)]
    match = DATABASE_URL_WITH_PASSWORD.search(line)
    if match and not match.group("host").endswith(PLACEHOLDER_HOST_ENDINGS):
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
    log = run_git("log", "--all", "-p", "--unified=0", "--no-color", "--no-ext-diff")
    for line in log.splitlines():
        if line.startswith("commit "):
            commit = line.split()[1][:10]
        elif line.startswith("+++ "):
            filename = line[4:].removeprefix("b/")
        elif line.startswith("+"):
            for kind in findings_in_line(line, private_values):
                problems.append(f"commit {commit}, {filename}: looks like a {kind}")
    return problems


def main() -> int:
    """Run all checks and print a short report. Returns the process exit code."""
    private_values = load_private_values()
    source = "patterns and local private values" if private_values else "patterns only"
    problems = (
        check_local_files_are_ignored()
        + scan_working_tree(private_values)
        + scan_history(private_values)
    )
    if problems:
        print(f"SECRET SCAN FAILED ({len(problems)} finding(s)). Do not push.")
        for problem in sorted(set(problems)):
            print(f"  - {problem}")
        return 1
    print(f"Secret scan passed: working tree and git history are clean ({source}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
