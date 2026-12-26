"""Tests for the unified `twig` CLI and deprecated `cascade-*` error stubs."""

import sys

import pytest
from typer.testing import CliRunner

import cli


def test_twig_help_lists_all_commands():
    import re

    runner = CliRunner()
    result = runner.invoke(cli.app, ["--help"])
    assert result.exit_code == 0
    # Extract exact command token names from the Commands table (first word after box border)
    listed = set(re.findall(r"^\s*│\s+([a-z][a-z0-9-]*)\b", result.output, re.MULTILINE))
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
    assert not missing, f"missing command(s) {sorted(missing)} in twig --help (found {sorted(listed)})"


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
