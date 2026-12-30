"""
Regression tests for the MCP detonation-path security fixes in mcp/sandbox.py.

VULN3 (symlink escape): the host must never follow a symlink when reading
artifacts out of the container-writable /out mount. `_read_regular_bytes` opens
O_NOFOLLOW and requires a regular single-link file, so a symlink planted at an
artifact path cannot make the host read an arbitrary host file.
"""
import os

import pytest

from mcp.sandbox import _read_regular_bytes, _evidence_blocks_clean, _MCP_RUNNER_PY


def test_reads_plain_regular_file(tmp_path):
    f = tmp_path / "strace.log"
    f.write_bytes(b"execve(...)\n")
    assert _read_regular_bytes(f) == b"execve(...)\n"


def test_symlink_is_refused(tmp_path):
    # Attacker plants a symlink at the artifact path pointing at a secret file.
    secret = tmp_path / "id_rsa"
    secret.write_bytes(b"-----BEGIN OPENSSH PRIVATE KEY-----\n")
    link = tmp_path / "sinkhole_events.jsonl"
    os.symlink(secret, link)
    # O_NOFOLLOW must refuse to traverse the symlink -> None, never the secret.
    assert _read_regular_bytes(link) is None


def test_directory_is_refused(tmp_path):
    d = tmp_path / "mcp_manifest.json"
    d.mkdir()
    assert _read_regular_bytes(d) is None


def test_missing_file_is_none(tmp_path):
    assert _read_regular_bytes(tmp_path / "nope.log") is None


def test_fifo_is_refused(tmp_path):
    fifo = tmp_path / "strace.log"
    try:
        os.mkfifo(fifo)
    except (AttributeError, OSError):
        pytest.skip("mkfifo unavailable on this platform")
    assert _read_regular_bytes(fifo) is None


def test_hardlink_is_refused(tmp_path):
    # A second hard link (nlink > 1) to the artifact is rejected: a legitimate
    # mirrored artifact always has exactly one link.
    target = tmp_path / "real"
    target.write_bytes(b"data")
    link = tmp_path / "strace.log"
    os.link(target, link)
    assert _read_regular_bytes(link) is None


# --- CodeRabbit follow-ups at head 6d43944 ------------------------------------

def test_evidence_blocks_clean_requires_session_complete():
    # Handshake never happened (connected false) -> must not be CLEAN.
    assert _evidence_blocks_clean({"connected": False, "session_complete": False})
    # Connected but discovery/probing never finished -> must not be CLEAN.
    assert _evidence_blocks_clean({"connected": True, "session_complete": False})
    # Sinkhole launched but never ready -> blind egress detection, not CLEAN.
    assert _evidence_blocks_clean(
        {"session_complete": True, "sinkhole_launched": True, "sinkhole_ready": False})
    # Fully complete session + sinkhole ready -> scoreable (not blocked).
    assert _evidence_blocks_clean(
        {"session_complete": True, "sinkhole_launched": True, "sinkhole_ready": True}) is None
    # Complete session, sinkhole not launched -> scoreable.
    assert _evidence_blocks_clean({"session_complete": True}) is None


def test_strace_argv_terminates_options_before_server_cmd():
    # `--` must sit immediately before server_cmd so a package-controlled start
    # token (e.g. a start script beginning "-u root ...") cannot be parsed as a
    # strace option and run the traced process as root.
    assert '"-o", STRACE_LOG, "--"] + server_cmd' in _MCP_RUNNER_PY


def test_session_complete_gated_on_successful_discovery():
    # The flag is set only inside the discovery_ok branch, and discovery_ok
    # rejects error/timeout responses — an empty-from-error tool list cannot
    # mark the session complete.
    assert "discovery_ok" in _MCP_RUNNER_PY
    assert '"error" not in tl' in _MCP_RUNNER_PY
    assert 'manifest["session_complete"] = True' in _MCP_RUNNER_PY


def test_start_script_runs_via_shell_with_python_shim():
    # Declared start scripts run through a shell (env prefixes / operators /
    # project-local bins) with a python->python3 shim — NOT shlex-split into argv.
    assert 'server_cmd = ["sh", "-c", _shell_line]' in _MCP_RUNNER_PY
    assert 'python() { python3 "$@"; }' in _MCP_RUNNER_PY
