"""Tests for the secret scanner (``scripts/secret_scan.py``).

Two rules keep these tests safe:

* No line of this file contains text that looks like a secret. Every fake
  secret is put together from harmless pieces while the tests run. Otherwise
  the scanner would report its own tests, and GitHub could refuse the push.
* No test runs git or reads the real ``.env``. Where the scanner would ask
  git, a fake answers with text that the test wrote, and an empty temporary
  folder takes the place of the project folder.
"""

import importlib.util
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from opspilot.config import PROJECT_ROOT
from tests.factories import FAKE_ENV, make_password_hash

DATABASE_FINDING = "database URL with a password"


def load_scanner() -> ModuleType:
    """Load the scanner from its file. ``scripts`` is a folder, not a package."""
    spec = importlib.util.spec_from_file_location(
        "secret_scan", PROJECT_ROOT / "scripts" / "secret_scan.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


secret_scan = load_scanner()

# A fake token that the scanner recognises, for the tests of whole files and commits.
FAKE_TOKEN = "ghp" + "_" + "a" * 36
FAKE_TOKEN_KIND = "GitHub token"

# Commit ids the way git prints them: 40 characters. A finding shows the first ten.
COMMIT_1 = "1111111111" + "a" * 30
COMMIT_2 = "2222222222" + "b" * 30
COMMIT_3 = "3333333333" + "c" * 30


def database_url(host: str, scheme: str = "postgresql") -> str:
    """Return a database URL for ``host`` with a made-up user and password."""
    return scheme + "://app_user:" + "made-up-password" + "@" + host + ":5432/app"


def message_log(*commits: tuple[str, str]) -> str:
    """Return what git prints for the scanner's question about commit messages.

    The command is ``git log -z --format=%H%n%B``. For every commit it prints
    the id, a line break, the message and a NUL character.

    Args:
        *commits: one ``(commit id, message)`` pair per commit.
    """
    return "".join(f"{commit_id}\n{message}\n\0" for commit_id, message in commits)


class FakeGit:
    """Stands in for git: answers the scanner's questions with text from the test."""

    def __init__(self):
        self.files = ""  # for "git ls-files": one file name per line
        self.changes = ""  # for "git log -p": every commit with the lines it changed
        self.messages = ""  # for "git log -z": every commit with its message
        self.commands = []  # the git commands the scanner asked for

    def __call__(self, *args):
        self.commands.append(args)
        if args[0] == "ls-files":
            return self.files
        return self.changes if "-p" in args else self.messages


@pytest.fixture(autouse=True)
def no_real_repository(monkeypatch, tmp_path) -> None:
    """Keep every test in this file away from git and from the real ``.env``."""

    def refuse(*args, **kwargs):
        raise AssertionError("These tests must not run git.")

    # The scanner starts git through the "subprocess" module. Only the scanner's
    # own reference to it is replaced, so nothing else in the test run changes.
    monkeypatch.setattr(secret_scan, "subprocess", SimpleNamespace(run=refuse))
    # An empty folder takes the place of the project: no .env, no files.
    monkeypatch.setattr(secret_scan, "ROOT", tmp_path)


@pytest.fixture
def git(monkeypatch) -> FakeGit:
    """Answer the scanner's questions to git with text that the test sets."""
    fake_git = FakeGit()
    monkeypatch.setattr(secret_scan, "run_git", fake_git)
    # This check starts git itself, once for every local secret file.
    monkeypatch.setattr(secret_scan, "check_local_files_are_ignored", lambda: [])
    return fake_git


@pytest.fixture(scope="module")
def fake_secrets() -> dict[str, str]:
    """One fake secret for every pattern of the scanner, keyed by its kind."""
    slack_ids = "T" + "0" * 8 + "/B" + "0" * 8 + "/" + "x" * 24
    return {
        "OpenRouter API key": "sk-or-" + "v1-" + "0a" * 16,
        "OpenAI-style API key": "sk-" + "Ab1" * 11,
        "Slack webhook URL": "https://hooks.slack.com/" + "services/" + slack_ids,
        "Atlassian API token": "ATATT" + "3" + "x" * 24,
        # A real argon2id hash, made right now from a made-up password.
        "argon2 password hash": make_password_hash("made-up-password"),
        "private key": "-----BEGIN " + "PRIVATE KEY-----",
        FAKE_TOKEN_KIND: FAKE_TOKEN,
        "AWS access key": "AKIA" + "A" * 16,
    }


# --------------------------------------------------------------------------
# findings_in_line: patterns
# --------------------------------------------------------------------------


@pytest.mark.parametrize("kind", sorted(secret_scan.SECRET_PATTERNS))
def test_every_pattern_finds_its_kind_of_secret(fake_secrets, kind):
    line = f"some_setting = '{fake_secrets[kind]}'"
    assert secret_scan.findings_in_line(line, {}) == [kind]


@pytest.mark.parametrize("algorithm", ["", "RSA ", "EC ", "OPENSSH ", "DSA "])
def test_private_keys_of_every_algorithm_are_found(algorithm):
    line = "-----BEGIN " + algorithm + "PRIVATE KEY-----"
    assert secret_scan.findings_in_line(line, {}) == ["private key"]


def test_several_secrets_in_one_line_are_all_reported(fake_secrets):
    line = (
        fake_secrets["AWS access key"] + " " + FAKE_TOKEN + " " + database_url("db.internal.corp")
    )
    assert secret_scan.findings_in_line(line, {}) == [
        FAKE_TOKEN_KIND,
        "AWS access key",
        DATABASE_FINDING,
    ]


@pytest.mark.parametrize(
    "line",
    [
        "",
        "A plain sentence about API keys, webhooks, tokens and passwords.",
        "OPENROUTER_API_KEY=",
        "OPERATOR_PASSWORD_HASH='<the output of make_password_hash.py>'",
        "sk-or-v1-<your key>",
        "$argon2id$not-a-real-hash",
        "-----BEGIN CERTIFICATE-----",
        "postgresql://db.internal.corp:5432/app",  # no password
        "postgresql://app_user@db.internal.corp/app",  # a user, but no password
        "sqlite:///history.db",
        *FAKE_ENV.values(),  # the fake settings that the other tests use
    ],
)
def test_clean_text_gives_no_findings(line):
    assert secret_scan.findings_in_line(line, {}) == []


def test_this_file_contains_no_text_that_looks_like_a_secret():
    lines = Path(__file__).read_text(encoding="utf-8").splitlines()
    for number, line in enumerate(lines, start=1):
        assert secret_scan.findings_in_line(line, {}) == [], f"line {number}"


# --------------------------------------------------------------------------
# findings_in_line: database URLs and placeholder hosts
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "prod-dbhost",  # only ends in the letters "host"
        "ghost",
        "notlocalhost",
        "db.internal.corp",
        "localhost.internal.corp",  # starts like a placeholder, but is another server
        "db.example.com",
        "example",  # not below ".example"
        "10.0.0.5",
    ],
)
def test_database_url_with_a_password_for_a_real_host_is_reported(host):
    assert secret_scan.findings_in_line(database_url(host), {}) == [DATABASE_FINDING]


@pytest.mark.parametrize(
    "host",
    ["localhost", "host", "db.example", "x.test", "db.invalid", "db.localhost", "LOCALHOST"],
)
def test_database_url_with_a_placeholder_host_is_skipped(host):
    assert secret_scan.findings_in_line(database_url(host), {}) == []


def test_placeholder_endings_only_match_whole_parts_of_a_host_name():
    # An ending without the dot would also match "prod-dbhost" or "contest".
    assert all(ending.startswith(".") for ending in secret_scan.PLACEHOLDER_HOST_ENDINGS)
    assert not secret_scan.is_placeholder_host("contest")
    assert secret_scan.is_placeholder_host("con.test")


@pytest.mark.parametrize("scheme", ["postgresql", "postgres", "postgresql+psycopg"])
def test_every_way_to_write_a_postgres_url_is_recognised(scheme):
    line = "DATABASE_URL=" + database_url("db.internal.corp", scheme)
    assert secret_scan.findings_in_line(line, {}) == [DATABASE_FINDING]


def test_placeholder_url_does_not_hide_a_real_one_in_the_same_line():
    real_after_placeholder = database_url("localhost") + " " + database_url("db.internal.corp")
    two_placeholders = database_url("localhost") + " " + database_url("db.example")
    assert secret_scan.findings_in_line(real_after_placeholder, {}) == [DATABASE_FINDING]
    assert secret_scan.findings_in_line(two_placeholders, {}) == []


# --------------------------------------------------------------------------
# findings_in_line: the private values from the local files
# --------------------------------------------------------------------------


def test_private_values_are_found_wherever_they_appear():
    private_values = {
        "made-up-jira-token": "value of JIRA_API_TOKEN",
        "made-up-operator-password": "operator password",
    }
    one = "curl -u someone@example.test:made-up-jira-token"
    both = "made-up-operator-password and made-up-jira-token"
    one_letter_short = "made-up-jira-toke"
    assert secret_scan.findings_in_line(one, private_values) == ["value of JIRA_API_TOKEN"]
    assert secret_scan.findings_in_line(both, private_values) == [
        "value of JIRA_API_TOKEN",
        "operator password",
    ]
    assert secret_scan.findings_in_line(one_letter_short, private_values) == []
    assert secret_scan.findings_in_line(one, {}) == []  # unknown without the local files


# --------------------------------------------------------------------------
# Scanning files, commits and commit messages (git is replaced by a fake)
# --------------------------------------------------------------------------


def test_working_tree_scan_reports_file_and_line_but_not_the_value(git, tmp_path):
    (tmp_path / "settings.py").write_text(f"DEBUG = False\nTOKEN = '{FAKE_TOKEN}'\n")
    (tmp_path / "README.md").write_text("Nothing secret in here.\n")
    git.files = "README.md\nsettings.py\nalready-deleted.txt\n"
    problems = secret_scan.scan_working_tree({})
    assert problems == [f"settings.py:2: looks like a {FAKE_TOKEN_KIND}"]
    assert FAKE_TOKEN not in " ".join(problems)


def test_history_scan_reports_the_commit_that_added_a_secret(git):
    git.changes = "\n".join(
        [
            f"commit {COMMIT_1}",
            "Author: Someone <someone@example.test>",
            "",
            "    Add the settings",
            "",
            "diff --git a/settings.py b/settings.py",
            "--- a/settings.py",
            "+++ b/settings.py",
            "@@ -1,0 +2 @@",
            f"+TOKEN = '{FAKE_TOKEN}'",
            f"commit {COMMIT_2}",
            "",
            "    Remove the token again",
            "",
            "diff --git a/settings.py b/settings.py",
            "--- a/settings.py",
            "+++ b/settings.py",
            "@@ -2 +1,0 @@",
            f"-TOKEN = '{FAKE_TOKEN}'",
        ]
    )
    problems = secret_scan.scan_history({})
    # Only the commit that added the line is reported, not the one that removed it.
    assert problems == [f"commit 1111111111, settings.py: looks like a {FAKE_TOKEN_KIND}"]
    assert FAKE_TOKEN not in " ".join(problems)


def test_history_scan_reads_an_added_line_that_looks_like_a_file_header(git):
    git.changes = "\n".join(
        [
            f"commit {COMMIT_1}",
            "",
            "    Add notes",
            "",
            "diff --git a/notes.txt b/notes.txt",
            "--- /dev/null",
            "+++ b/notes.txt",
            "@@ -0,0 +1,2 @@",
            "+a harmless line",
            # The text of this added line starts with "++ ", so git prints "+++ ...".
            f"+++ token {FAKE_TOKEN}",
        ]
    )
    problems = secret_scan.scan_history({})
    assert problems == [f"commit 1111111111, notes.txt: looks like a {FAKE_TOKEN_KIND}"]


def test_history_scan_asks_git_for_merge_commits_as_well(git):
    git.changes = "\n".join(
        [
            # With "-m" git prints a merge once for each parent, in this form.
            f"commit {COMMIT_3} (from {COMMIT_1})",
            "Merge: 1111111 2222222",
            "",
            "    Merge branch 'feature'",
            "",
            "diff --git a/settings.py b/settings.py",
            "--- a/settings.py",
            "+++ b/settings.py",
            "@@ -1,0 +2 @@",
            f"+TOKEN = '{FAKE_TOKEN}'",
        ]
    )
    problems = secret_scan.scan_history({})
    assert problems == [f"commit 3333333333, settings.py: looks like a {FAKE_TOKEN_KIND}"]
    (command,) = git.commands
    assert "-m" in command  # without it git would not show what a merge changed


def test_commit_messages_are_scanned(git):
    git.messages = message_log(
        (COMMIT_1, f"Add the deploy script\n\nThe token for the build server is {FAKE_TOKEN}"),
        (COMMIT_2, "Fix a typo"),
        (COMMIT_3, "Connect with " + database_url("prod-dbhost")),
    )
    problems = secret_scan.scan_commit_messages({})
    assert problems == [
        f"commit 1111111111, message: looks like a {FAKE_TOKEN_KIND}",
        f"commit 3333333333, message: looks like a {DATABASE_FINDING}",
    ]
    assert FAKE_TOKEN not in " ".join(problems)
    assert "made-up-password" not in " ".join(problems)
    # The fake answered the question the scanner really asks git.
    assert git.commands == [("log", "--all", "-z", "--format=%H%n%B")]


def test_private_values_are_found_in_commit_messages_too(git):
    git.messages = message_log((COMMIT_1, "Token: made-up-jira-token"))
    problems = secret_scan.scan_commit_messages({"made-up-jira-token": "value of JIRA_API_TOKEN"})
    assert problems == ["commit 1111111111, message: looks like a value of JIRA_API_TOKEN"]


def test_main_passes_when_nothing_is_found(git, capsys):
    git.messages = message_log((COMMIT_1, "Fix a typo"))
    assert secret_scan.main() == 0
    assert "Secret scan passed" in capsys.readouterr().out


def test_main_fails_for_a_secret_in_a_commit_message_without_printing_it(git, capsys):
    git.messages = message_log((COMMIT_1, f"Use {FAKE_TOKEN} for the build"))
    assert secret_scan.main() == 1
    printed = capsys.readouterr().out
    assert "SECRET SCAN FAILED (1 finding(s))" in printed
    assert f"commit 1111111111, message: looks like a {FAKE_TOKEN_KIND}" in printed
    assert FAKE_TOKEN not in printed


# --------------------------------------------------------------------------
# A git command that fails
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("outcome", "expected"),
    [
        (SimpleNamespace(returncode=128, stdout=""), "git log failed with exit code 128"),
        (OSError("no such file"), "git log could not be started"),
    ],
    ids=["git reports an error", "git cannot be started"],
)
def test_a_failing_git_command_is_an_error_and_never_an_empty_answer(
    monkeypatch, outcome, expected
):
    def run(*args, **kwargs):
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(secret_scan, "subprocess", SimpleNamespace(run=run))
    with pytest.raises(secret_scan.GitError, match=expected):
        secret_scan.run_git("log", "--all")


def test_git_output_is_returned_when_the_command_worked(monkeypatch):
    answer = SimpleNamespace(returncode=0, stdout="README.md\n")
    monkeypatch.setattr(secret_scan, "subprocess", SimpleNamespace(run=lambda *a, **k: answer))
    assert secret_scan.run_git("ls-files") == "README.md\n"


def test_main_fails_when_git_cannot_answer(monkeypatch, capsys):
    def broken_git(*args):
        raise secret_scan.GitError("git log failed with exit code 128")

    monkeypatch.setattr(secret_scan, "run_git", broken_git)
    monkeypatch.setattr(secret_scan, "check_local_files_are_ignored", lambda: [])
    assert secret_scan.main() == 1
    printed = capsys.readouterr().out
    assert "SECRET SCAN FAILED: git log failed with exit code 128" in printed
    assert "Secret scan passed" not in printed
