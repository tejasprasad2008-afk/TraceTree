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


def _session_complete_for(tl):
    """
    Faithful harness of the runner's discovery -> session_complete step: uses the
    REAL injected predicate and mirrors the exact gating (flag set only inside the
    `if discovery_ok:` branch). test_session_complete_assignment_nested_under_discovery
    (below) proves the real runner keeps this same structure via AST.
    """
    manifest = {"session_complete": False}
    discovery_ok = _discovery_succeeded(tl)
    if discovery_ok:
        manifest["session_complete"] = True
    return manifest["session_complete"]


def test_session_complete_true_only_for_successful_discovery():
    # Behavioral: assert the RESULTING session_complete value for each outcome.
    assert _session_complete_for({"result": {"tools": [{"name": "x"}]}}) is True  # success
    assert _session_complete_for({"result": {"tools": []}}) is True               # success, empty
    assert _session_complete_for(None) is False                                   # timeout
    assert _session_complete_for({"error": {"code": -32601}}) is False            # error


def _is_session_complete_true_assign(node):
    import ast
    return (isinstance(node, ast.Assign) and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Subscript)
            and isinstance(node.targets[0].value, ast.Name)
            and node.targets[0].value.id == "manifest"
            and isinstance(node.targets[0].slice, ast.Constant)
            and node.targets[0].slice.value == "session_complete"
            and isinstance(node.value, ast.Constant) and node.value.value is True)


def test_session_complete_assignment_nested_under_discovery():
    # Structural guard via AST (not indentation): every
    # `manifest["session_complete"] = True` must live in the BODY of an
    # `if discovery_ok:` block. Moving it out (so it fires on timeout/error)
    # fails this test.
    import ast
    assert "discovery_ok = _discovery_succeeded(tl)" in _MCP_RUNNER_PY
    tree = ast.parse(_MCP_RUNNER_PY)
    assigns = [n for n in ast.walk(tree) if _is_session_complete_true_assign(n)]
    assert assigns, "no `manifest['session_complete'] = True` assignment found"

    discovery_ifs = [n for n in ast.walk(tree)
                     if isinstance(n, ast.If) and isinstance(n.test, ast.Name)
                     and n.test.id == "discovery_ok"]
    assert discovery_ifs, "no `if discovery_ok:` block found"

    def in_body(stmts, target):
        return any(child is target for s in stmts for child in ast.walk(s))

    for a in assigns:
        assert any(in_body(f.body, a) for f in discovery_ifs), \
            "session_complete=True is not nested in an `if discovery_ok:` body"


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


def test_flush_worker_drained_before_final_dump():
    # Finding (round 6): a bare join(timeout=5) could return while the worker was
    # still copying, letting a late flush overwrite the published evidence after
    # dump(). Teardown must loop-join until not is_alive(), and fail closed if it
    # will not drain.
    src = _MCP_RUNNER_PY
    assert "_flush_thread.join(timeout=5)" not in src, "bare timeout join still present"
    assert "while _flush_thread.is_alive()" in src, "drain loop missing"
    assert 'manifest["session_complete"] = False' in src, "fail-closed path missing"
    assert "flush_worker_did_not_drain" in src
