"""
Root conftest for TraceTree test suite.

Sets TRACETREE_SESSION_DIR to a tmp path so that importing cli.py during
collection does not fail in sandboxed or restricted environments where the
default XDG session dir may not be writable or stat-able.
"""
import os
import tempfile
import pathlib

# Set before any test module imports cli, so _SESSION_DIR resolves to /tmp.
_tmp_sessions = pathlib.Path(tempfile.mkdtemp(prefix="tracetree-test-sessions-"))
os.environ.setdefault("TRACETREE_SESSION_DIR", str(_tmp_sessions))
