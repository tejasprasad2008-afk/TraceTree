"""
Regression tests for the MCP detonation-path security fixes in mcp/sandbox.py.

VULN3 (symlink escape): the host must never follow a symlink when reading
artifacts out of the container-writable /out mount. `_read_regular_bytes` opens
O_NOFOLLOW and requires a regular single-link file, so a symlink planted at an
artifact path cannot make the host read an arbitrary host file.
"""
import os

import pytest

from mcp.sandbox import _read_regular_bytes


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
