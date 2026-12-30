"""
Regression tests for the MCP detonation-path security fixes in mcp/sandbox.py.

VULN3 (symlink escape): the host must never follow a symlink when reading
artifacts out of the container-writable /out mount. `_read_regular_bytes` opens
O_NOFOLLOW and requires a regular single-link file, so a symlink planted at an
artifact path cannot make the host read an arbitrary host file.
"""
import os
import stat

import pytest

from mcp.sandbox import (
    _read_regular_bytes,
    _evidence_blocks_clean,
    _discovery_succeeded,
    _mirror,
    _MCP_RUNNER_PY,
)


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


def test_discovery_succeeded_only_for_real_response():
    # This is the EXACT predicate injected into the in-container runner, so these
    # assertions exercise the real gating logic (not source text).
    # success — real response, tools is a list (incl. a valid empty list):
    assert _discovery_succeeded({"result": {"tools": [{"name": "x"}]}}) is True
    assert _discovery_succeeded({"result": {"tools": []}}) is True
    # timeout — send() returns None:
    assert _discovery_succeeded(None) is False
    # error response:
    assert _discovery_succeeded({"error": {"code": -32601, "message": "no"}}) is False
    # malformed result (tools missing / not a list):
    assert _discovery_succeeded({"result": {}}) is False
    assert _discovery_succeeded({"result": {"tools": None}}) is False


def test_session_complete_only_set_inside_discovery_branch():
    # Structural guard: moving `manifest["session_complete"] = True` OUT of the
    # `if discovery_ok:` block (so it fires on timeout/error) must fail this test.
    src = _MCP_RUNNER_PY
    assert "discovery_ok = _discovery_succeeded(tl)" in src
    lines = src.splitlines()
    gi = next(i for i, l in enumerate(lines) if l.strip() == "if discovery_ok:")
    if_indent = len(lines[gi]) - len(lines[gi].lstrip())
    sc = [i for i, l in enumerate(lines) if 'manifest["session_complete"] = True' in l]
    assert sc, "session_complete assignment missing"
    for i in sc:
        assert i > gi, "session_complete set before the discovery branch"
        indent = len(lines[i]) - len(lines[i].lstrip())
        assert indent > if_indent, "session_complete not nested inside `if discovery_ok:`"


def test_mirror_publishes_host_readable_artifact(tmp_path):
    # Finding 1 regression: mkstemp creates 0600; os.replace preserves it, which
    # on rootful Linux left published /out artifacts unreadable by the host user.
    # _mirror must chmod published copies to a host-readable mode.
    src = tmp_path / "evidence.log"
    src.write_bytes(b"strace data")
    dst = tmp_path / "out" / "strace.log"
    dst.parent.mkdir()
    _mirror(str(src), dst)
    assert dst.exists() and dst.read_bytes() == b"strace data"
    assert stat.S_IMODE(dst.stat().st_mode) & 0o044, "published artifact not host-readable"


def test_start_script_runs_via_shell_with_python_shim():
    # Declared start scripts run through a shell (env prefixes / operators /
    # project-local bins) with a python->python3 shim — NOT shlex-split into argv.
    assert 'server_cmd = ["sh", "-c", _shell_line]' in _MCP_RUNNER_PY
    assert 'python() { python3 "$@"; }' in _MCP_RUNNER_PY
