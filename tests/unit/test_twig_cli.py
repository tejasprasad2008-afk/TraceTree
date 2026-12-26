"""Tests for the unified `twig` CLI and deprecated `cascade-*` error stubs."""

import sys

import pytest
from typer.testing import CliRunner

import cli


def test_twig_help_lists_all_commands():
    import typer.main

    runner = CliRunner()
    result = runner.invoke(cli.app, ["--help"])
    assert result.exit_code == 0
    click_cmd = typer.main.get_command(cli.app)
    listed = set(click_cmd.commands.keys())
    expected = {
        "analyze",
        "mcp",
        "watch",
        "check",
        "scan",
        "diff",
        "setup",
        "dashboard",
        "audit",
        "train",
        "cve-sync",
        "adaptive-npm",
        "install-hook",
        "uninstall-hook",
    }
    missing = expected - listed
    assert not missing, f"missing command(s) {sorted(missing)} in twig CLI (found {sorted(listed)})"


@pytest.mark.parametrize(
    "old_cmd,expected",
    [
        ("cascade-analyze", "twig analyze"),
        ("cascade-scan", "twig scan"),
        ("cascade-watch", "twig watch"),
        ("cascade-check", "twig check"),
        ("cascade-train", "twig train"),
        ("cascade-audit", "twig audit"),
        ("cascade-dashboard", "twig dashboard"),
        ("cascade-cve-sync", "twig cve-sync"),
        ("cascade-install-hook", "twig install-hook"),
        ("cascade-uninstall-hook", "twig uninstall-hook"),
        ("cascade-adaptive-npm", "twig adaptive-npm"),
    ],
)
def test_deprecated_cascade_cli_exits_nonzero_and_points_to_twig(old_cmd, expected, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", [f"/usr/local/bin/{old_cmd}", "requests"])
    with pytest.raises(SystemExit) as exc:
        cli.deprecated_cascade_cli()
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert f"'{old_cmd}' has been replaced by 'twig'" in err
    assert expected in err
