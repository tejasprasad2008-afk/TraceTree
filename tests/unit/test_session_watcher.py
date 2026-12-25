"""Tests for the clone phase of SessionWatcher. git and the sandbox are mocked."""

import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from watcher.session import SessionWatcher

URL = "https://github.com/example/project.git"


def run_to_end(watcher):
    watcher.start()
    return watcher.wait(timeout=10)


def test_missing_repo_is_cloned_and_then_scanned(tmp_path):
    target = tmp_path / "project"

    def fake_clone(command, **kwargs):
        Path(command[-1]).mkdir()
        (target / "requirements.txt").write_text("requests\n", encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, "", "")

    watcher = SessionWatcher(str(target), repo_url=URL, timeout=30)
    with patch("watcher.session.subprocess.run", side_effect=fake_clone) as run, patch(
        "watcher.session.run_sandbox", return_value=None
    ) as sandbox:
        status = run_to_end(watcher)

    assert status["phase"] == "done"
    assert status["error"] is None
    command = run.call_args.args[0]
    assert command == ["git", "clone", "--depth", "1", "--", URL, str(target)]
    assert not run.call_args.kwargs.get("shell")
    assert run.call_args.kwargs["timeout"] == 30
    assert run.call_args.kwargs["env"]["GIT_TERMINAL_PROMPT"] == "0"
    sandbox.assert_called_once_with("requests", "pip")


def test_existing_repo_is_not_cloned(tmp_path):
    with patch("watcher.session.subprocess.run") as run:
        status = run_to_end(SessionWatcher(str(tmp_path), repo_url=URL))

    run.assert_not_called()
    assert status["phase"] == "done"


@pytest.mark.parametrize(
    "url",
    [
        "git@github.com:example/project.git",
        "ssh://github.com/example/project.git",
        "file:///etc",
        "ext::sh -c id",
        "--upload-pack=id",
        "https://",
        "",
    ],
)
def test_other_urls_are_refused_without_running_git(tmp_path, url):
    with patch("watcher.session.subprocess.run") as run:
        status = run_to_end(SessionWatcher(str(tmp_path / "project"), repo_url=url))

    run.assert_not_called()
    assert status["phase"] == "error"
    assert "http" in status["error"]


@pytest.mark.parametrize(
    "failure, message",
    [
        (
            subprocess.CalledProcessError(128, "git", stderr="fatal: repository not found\n"),
            "repository not found",
        ),
        (subprocess.CalledProcessError(128, "git", stderr=""), "exit code 128"),
        (FileNotFoundError("git"), "git is not installed"),
    ],
)
def test_failed_clone_ends_in_the_error_phase(tmp_path, failure, message):
    with patch("watcher.session.subprocess.run", side_effect=failure), patch(
        "watcher.session.run_sandbox"
    ) as sandbox:
        status = run_to_end(SessionWatcher(str(tmp_path / "project"), repo_url=URL))

    sandbox.assert_not_called()
    assert status["phase"] == "error"
    assert message in status["error"]


def test_timed_out_clone_leaves_no_partial_checkout(tmp_path):
    target = tmp_path / "project"

    def slow_clone(command, **kwargs):
        (target / ".git").mkdir(parents=True)
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    with patch("watcher.session.subprocess.run", side_effect=slow_clone):
        status = run_to_end(SessionWatcher(str(target), repo_url=URL, timeout=5))

    assert status["phase"] == "error"
    assert "timed out after 5s" in status["error"]
    assert not target.exists()


@pytest.mark.parametrize(
    "error",
    [
        lambda command: subprocess.CalledProcessError(
            128, command, stderr=f"fatal: unable to access '{command[-2]}'"
        ),
        lambda command: subprocess.TimeoutExpired(command, 5),
    ],
)
def test_failed_clone_hides_the_password_and_leaves_no_checkout(tmp_path, caplog, error):
    target = tmp_path / "project"

    def failing_clone(command, **kwargs):
        target.mkdir()
        raise error(command)

    url = "https://user:s3cret@github.com/example/project.git"
    with patch("watcher.session.subprocess.run", side_effect=failing_clone):
        status = run_to_end(SessionWatcher(str(target), repo_url=url, timeout=5))

    assert status["phase"] == "error"
    assert "s3cret" not in status["error"]
    assert "SessionWatcher crashed" in caplog.text
    assert "s3cret" not in caplog.text
    assert not target.exists()
