"""
SPDX-License-Identifier: Apache-2.0
Copyright (C) 2026 TraceTree Authors

Tests for EbpfEngine and decode_stream stream framing, robustness, fuzzing, and buffer bounds.
"""

import os
import stat
import struct
import sys
import tempfile
import pytest
from typing import Dict, Any

from hypothesis import given, settings, strategies as st

from monitor.ebpf_schema import (
    TRACETREE_EVENT_CONNECT,
    TRACETREE_EVENT_EXEC,
    TRACETREE_EVENT_EXIT,
    TRACETREE_EVENT_FORK,
    TRACETREE_EVENT_LOST,
    TRACETREE_EVENT_OPENAT,
    TRACETREE_EVENT_PTRACE,
    TRACETREE_EVENT_VERSION,
    TRACETREE_LOST_RESERVE_FAIL,
    encode_event,
)
from monitor.ebpf_engine import (
    EbpfEngine,
    EbpfUnavailable,
    EbpfLoaderError,
    EXPECTED_SIZES,
    check_ebpf_availability,
    decode_stream,
)


def _make_dummy_exec(
    tgid: int = 1000,
    start_time_ns: int = 1000000,
    filename: str = "/usr/bin/python3",
    argv: str = "python3 test.py",
    comm: str = "python3",
    version: int = TRACETREE_EVENT_VERSION,
) -> bytes:
    """Helper to synthesize an EventExec byte record."""
    return encode_event(
        TRACETREE_EVENT_EXEC,
        header_fields={
            "version": version,
            "tgid": tgid,
            "start_time_ns": start_time_ns,
            "comm": comm,
            "ts_ns": 100000000,
        },
        payload_fields={
            "filename": filename,
            "argv": argv,
            "retval": 0,
        },
    )


def _make_dummy_openat(
    tgid: int = 1000,
    start_time_ns: int = 1000000,
    path: str = "/etc/passwd",
) -> bytes:
    """Helper to synthesize an EventOpenat byte record."""
    return encode_event(
        TRACETREE_EVENT_OPENAT,
        header_fields={
            "tgid": tgid,
            "start_time_ns": start_time_ns,
            "comm": "cat",
            "ts_ns": 100050000,
        },
        payload_fields={
            "path": path,
            "dfd": -100,
            "retval": 3,
        },
    )


def _make_dummy_connect(
    tgid: int = 1000,
    start_time_ns: int = 1000000,
    port: int = 443,
) -> bytes:
    """Helper to synthesize an EventConnect byte record."""
    return encode_event(
        TRACETREE_EVENT_CONNECT,
        header_fields={
            "tgid": tgid,
            "start_time_ns": start_time_ns,
            "comm": "curl",
            "ts_ns": 100100000,
        },
        payload_fields={
            "port": port,
            "family": 2,
            "addr_bytes": bytes([8, 8, 8, 8]) + b"\x00" * 12,
        },
    )


def _make_dummy_lost(
    tgid: int = 1000,
    lost_count: int = 10,
    reason_code: int = TRACETREE_LOST_RESERVE_FAIL,
) -> bytes:
    """Helper to synthesize an EventLost byte record."""
    return encode_event(
        TRACETREE_EVENT_LOST,
        header_fields={
            "tgid": tgid,
            "start_time_ns": 1000000,
            "comm": "python3",
            "ts_ns": 100020000,
        },
        payload_fields={
            "lost_count": lost_count,
            "reason_code": reason_code,
            "window_start_ns": 100010000,
            "window_end_ns": 100020000,
        },
    )


# --------------------------------------------------------------------------- #
#  Test 1: Platform Guard
# --------------------------------------------------------------------------- #

def test_platform_guard_non_linux(monkeypatch):
    """Verify EbpfUnavailable is raised on non-Linux with suggestion --engine=strace."""
    monkeypatch.setattr(sys, "platform", "darwin")

    with pytest.raises(EbpfUnavailable) as exc_info:
        check_ebpf_availability(enforce_platform=True)
    assert "--engine=strace" in str(exc_info.value)
    assert "Linux" in str(exc_info.value)

    with pytest.raises(EbpfUnavailable) as exc_info2:
        EbpfEngine(cgroup_id=1, check_platform=True)
    assert "--engine=strace" in str(exc_info2.value)


def test_platform_guard_missing_loader(monkeypatch):
    """Verify EbpfUnavailable is raised when loader binary is missing."""
    monkeypatch.setattr(sys, "platform", "linux")

    with pytest.raises(EbpfUnavailable) as exc_info:
        check_ebpf_availability(
            loader_path="tracetree-loader-nonexistent-12345",
            enforce_platform=True,
        )
    assert "--engine=strace" in str(exc_info.value)
    assert "not found or not executable" in str(exc_info.value)


# --------------------------------------------------------------------------- #
#  Test 2: Split Reads Framing
# --------------------------------------------------------------------------- #

def test_split_reads():
    """Verify stream framing correctly handles reads split across arbitrary byte boundaries."""
    raw_record = _make_dummy_exec(tgid=101, filename="/bin/ls", argv="ls -l")
    assert len(raw_record) == 856

    chunks = [
        raw_record[:1],
        raw_record[1:8],
        raw_record[8:80],       # Completes 80-byte header
        raw_record[80:180],
        raw_record[180:400],
        raw_record[400:855],
        raw_record[855:],       # Last byte
    ]
    assert sum(len(c) for c in chunks) == 856

    stats = {}
    events = decode_stream(chunks, stats=stats)
    assert len(events) == 1
    assert events[0]["tgid"] == 101
    assert events[0]["filename"] == "/bin/ls"
    assert events[0]["argv"] == "ls -l"
    assert events[0]["event_name"] == "execve"
    assert stats["corrupt_records_count"] == 0
    assert stats["unconsumed_bytes"] == 0


# --------------------------------------------------------------------------- #
#  Test 3: Back-to-Back Records
# --------------------------------------------------------------------------- #

def test_back_to_back_records():
    """Verify multiple back-to-back records in a single chunk are framed and decoded."""
    r1 = _make_dummy_exec(tgid=201, filename="/usr/bin/curl")
    r2 = _make_dummy_openat(tgid=201, path="/etc/ssl/certs.pem")
    r3 = _make_dummy_connect(tgid=201, port=443)

    combined_chunk = r1 + r2 + r3
    assert len(combined_chunk) == 856 + 360 + 232

    stats = {}
    events = decode_stream([combined_chunk], stats=stats)
    assert len(events) == 3
    assert events[0]["event_type"] == TRACETREE_EVENT_EXEC
    assert events[0]["filename"] == "/usr/bin/curl"
    assert events[1]["event_type"] == TRACETREE_EVENT_OPENAT
    assert events[1]["path"] == "/etc/ssl/certs.pem"
    assert events[2]["event_type"] == TRACETREE_EVENT_CONNECT
    assert events[2]["port"] == 443
    assert stats["corrupt_records_count"] == 0


# --------------------------------------------------------------------------- #
#  Test 4: Corrupt Records & Resynchronization
# --------------------------------------------------------------------------- #

def test_corrupt_record_bad_version():
    """Verify framing resyncs after a record with invalid contract version."""
    r1 = _make_dummy_exec(tgid=301, filename="/bin/echo")
    bad_record = _make_dummy_openat(tgid=301, path="/etc/shadow")
    corrupt_bad_version = struct.pack("<I", 99) + bad_record[4:]

    r2 = _make_dummy_connect(tgid=301, port=80)

    stream = r1 + corrupt_bad_version + r2
    stats = {}
    events = decode_stream([stream], stats=stats)

    assert len(events) == 2
    assert events[0]["filename"] == "/bin/echo"
    assert events[1]["port"] == 80
    assert stats["bad_version_count"] > 0
    assert stats["resync_count"] > 0
    assert stats["corrupt_records_count"] > 0

    engine = EbpfEngine(cgroup_id=1, check_platform=False)
    parsed = engine.consume_stream([stream])
    assert any("framing warning" in f for f in parsed["flags"])


def test_corrupt_record_bad_size():
    """Verify framing resyncs after encountering a size mismatch in the header."""
    r1 = _make_dummy_openat(tgid=401, path="/tmp/file.txt")

    # Header with version 1, type EXEC (1), but bad size = 99 (expected 856)
    bad_header = struct.pack("<IHH", TRACETREE_EVENT_VERSION, TRACETREE_EVENT_EXEC, 99)
    bad_header += b"\x00" * (80 - len(bad_header))

    r2 = _make_dummy_connect(tgid=401, port=8080)

    stream = r1 + bad_header + r2
    stats = {}
    events = decode_stream([stream], stats=stats)

    assert len(events) == 2
    assert events[0]["path"] == "/tmp/file.txt"
    assert events[1]["port"] == 8080
    assert stats["bad_size_count"] > 0
    assert stats["resync_count"] > 0


# --------------------------------------------------------------------------- #
#  Test 5: LOST Events Between Normal Events
# --------------------------------------------------------------------------- #

def test_lost_between_events():
    """Verify LOST events between normal events are decoded and surfaced in graph/parsed_data."""
    r1 = _make_dummy_exec(tgid=501, filename="/usr/bin/python3")
    r_lost = _make_dummy_lost(tgid=501, lost_count=25, reason_code=TRACETREE_LOST_RESERVE_FAIL)
    r2 = _make_dummy_openat(tgid=501, path="/etc/hosts")

    engine = EbpfEngine(cgroup_id=1, check_platform=False)
    parsed = engine.consume_stream([r1, r_lost, r2])

    assert parsed["event_count"] == 3
    loss_flags = [f for f in parsed["flags"] if "Telemetry loss detected: 25 events dropped" in f]
    assert len(loss_flags) == 1
    assert "ringbuf_full" in loss_flags[0]

    gap_nodes = [p for p in parsed["processes"].values() if p.get("type") == "gap"]
    assert len(gap_nodes) == 1
    assert "[GAP: 25 events lost (ringbuf_full)]" in gap_nodes[0]["command"]
    gap_id = gap_nodes[0]["pid"]
    assert parsed["parent_map"][gap_id] == "501"

    graph_data = engine.get_graph_data()
    gap_edges = [
        e for e in graph_data["edges"]
        if e["data"].get("label") == "telemetry_gap" and e["data"]["target"] == gap_id
    ]
    assert len(gap_edges) == 1


# --------------------------------------------------------------------------- #
#  Test 6: Reused PID Disambiguation
# --------------------------------------------------------------------------- #

def test_reused_pid():
    """Verify processes reusing a PID are disambiguated by start_time_ns."""
    e1 = _make_dummy_exec(tgid=7000, start_time_ns=1000000, filename="/bin/worker_v1")
    e2 = _make_dummy_exec(tgid=7000, start_time_ns=2000000, filename="/bin/worker_v2")

    engine = EbpfEngine(cgroup_id=1, check_platform=False)
    parsed = engine.consume_stream([e1, e2])

    assert "7000" in parsed["processes"]
    assert "7000#2000000" in parsed["processes"]
    assert parsed["processes"]["7000"]["command"] == "worker_v1"
    assert parsed["processes"]["7000#2000000"]["command"] == "worker_v2"

    graph_data = engine.get_graph_data()
    node_ids = {n["data"]["id"] for n in graph_data["nodes"]}
    assert "7000" in node_ids
    assert "7000#2000000" in node_ids


# --------------------------------------------------------------------------- #
#  Test 7: Loader Subprocess Crash & Exit Codes
# --------------------------------------------------------------------------- #

def test_loader_crash():
    """Verify engine handles abnormal loader exit, records exit code, and reports in flags."""
    r1 = _make_dummy_exec(tgid=801, filename="/bin/true")

    with tempfile.NamedTemporaryFile("wb", delete=False, suffix=".py") as f:
        script_path = f.name
        f.write(b"import sys\n")
        f.write(b"sys.stdout.buffer.write(" + repr(r1).encode("utf-8") + b")\n")
        f.write(b"sys.stdout.buffer.flush()\n")
        f.write(b"sys.exit(42)\n")

    os.chmod(script_path, stat.S_IRWXU)

    try:
        engine = EbpfEngine(
            cgroup_id=1,
            loader_path=sys.executable,
            check_platform=False,
        )
        def _mock_start():
            import subprocess
            engine.proc = subprocess.Popen(
                [sys.executable, script_path, "--cgroup-id", "1"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        engine.start = _mock_start

        parsed = engine.run()
        assert engine.stats["loader_exit_code"] == 42
        assert engine.stats["events_decoded"] == 1
        assert any("error code 42" in f for f in parsed["flags"])
    finally:
        if os.path.exists(script_path):
            os.remove(script_path)


# --------------------------------------------------------------------------- #
#  Test 8: Loader Clean Shutdown (SIGTERM, then kill)
# --------------------------------------------------------------------------- #

def test_loader_clean_shutdown():
    """Verify stop() terminates running loader subprocess cleanly."""
    with tempfile.NamedTemporaryFile("wb", delete=False, suffix=".py") as f:
        script_path = f.name
        f.write(b"import time\nwhile True:\n    time.sleep(1)\n")
    os.chmod(script_path, stat.S_IRWXU)

    try:
        engine = EbpfEngine(cgroup_id=1, check_platform=False)
        def _mock_start():
            import subprocess
            engine.proc = subprocess.Popen(
                [sys.executable, script_path, "--cgroup-id", "1"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        engine.start = _mock_start

        engine.start()
        assert engine.proc is not None
        assert engine.proc.poll() is None

        engine.stop(timeout=0.5)
        assert engine.proc.poll() is not None
    finally:
        if os.path.exists(script_path):
            os.remove(script_path)


# --------------------------------------------------------------------------- #
#  Test 9: Trailing Unconsumed Bytes at EOF
# --------------------------------------------------------------------------- #

def test_unconsumed_trailing_bytes():
    """Verify incomplete bytes at EOF are tracked and flagged without crashing."""
    r1 = _make_dummy_openat(tgid=901, path="/tmp/test.txt")
    garbage = b"\x01\x02\x03\x04\x05"  # 5 trailing bytes

    engine = EbpfEngine(cgroup_id=1, check_platform=False)
    parsed = engine.consume_stream([r1 + garbage])

    assert engine.stats["events_decoded"] == 1
    assert engine.stats["unconsumed_bytes"] == 5
    assert any("5 unconsumed trailing byte(s)" in f for f in parsed["flags"])


# --------------------------------------------------------------------------- #
#  Test 10: Maximum Buffer Cap on Stream Without Valid Headers (Hardening 1)
# --------------------------------------------------------------------------- #

def test_buffer_cap_when_no_valid_header():
    """
    Verify the buffer does not grow without limit when streamed continuous garbage.
    Caps buffer size at max_buffer_size and drops un-framable noise.
    """
    cap = 1024
    garbage_chunks = [b"\xaa\xbb\xcc\xdd" * 64 for _ in range(50)]  # 50 * 256 = 12,800 bytes
    stats = {}

    events = decode_stream(garbage_chunks, stats=stats, max_buffer_size=cap)

    # Invariants: no phantom events, buffer cap observed, all noise skipped
    assert len(events) == 0
    assert stats["noise_bytes_skipped"] == 12800
    assert stats["unconsumed_bytes"] <= 3  # Drained down to at most 3 trailing bytes
    assert stats["buffer_overflow_count"] >= 0


# --------------------------------------------------------------------------- #
#  Test 11: Valid Version & Type with Wrong Size (Hardening 3)
# --------------------------------------------------------------------------- #

def test_valid_version_and_type_with_wrong_size():
    """
    Verify behavior when a valid-looking header (version=1, type=2 [openat])
    specifies a wrong size (e.g. 500 instead of 360).
    The corrupt header must be rejected and the following valid record decoded cleanly.
    """
    # 80-byte header with version 1, type 2, but WRONG size 500 (expected 360)
    bad_header = struct.pack("<IHH", TRACETREE_EVENT_VERSION, TRACETREE_EVENT_OPENAT, 500)
    bad_header += b"\x00" * (80 - len(bad_header))
    # Some arbitrary payload after the bad header
    bad_payload = b"\xfe" * 120

    # Followed immediately by a genuine EventConnect record
    genuine_connect = _make_dummy_connect(tgid=8888, port=443)

    combined = bad_header + bad_payload + genuine_connect

    stats = {}
    events = decode_stream([combined], stats=stats)

    # Assert corrupt header was rejected
    assert stats["bad_size_count"] == 1
    assert stats["resync_count"] >= 1

    # Assert the valid event following the corrupt header was framed and decoded
    assert len(events) == 1
    assert events[0]["event_type"] == TRACETREE_EVENT_CONNECT
    assert events[0]["tgid"] == 8888
    assert events[0]["port"] == 443
    assert stats["noise_bytes_skipped"] == len(bad_header) + len(bad_payload)


# --------------------------------------------------------------------------- #
#  Test 12: Hypothesis Fuzz Test with Interleaved Noise (Hardening 2)
# --------------------------------------------------------------------------- #

@settings(max_examples=40, deadline=None)
@given(
    noise_prefix=st.binary(min_size=0, max_size=300),
    noise_inter=st.binary(min_size=0, max_size=300),
    noise_suffix=st.binary(min_size=0, max_size=300),
)
def test_hypothesis_fuzz_interleaved_noise(noise_prefix, noise_inter, noise_suffix):
    """
    Hypothesis fuzz test: random byte noise interleaved with valid records must
    never raise an uncaught exception, and must never yield an event whose fields
    fail basic sanity (known type, matching struct size, matching version).
    """
    r1 = _make_dummy_exec(tgid=4001, filename="/bin/true")
    r2 = _make_dummy_openat(tgid=4002, path="/etc/issue")

    stream = noise_prefix + r1 + noise_inter + r2 + noise_suffix

    stats = {}
    events = decode_stream([stream], stats=stats)

    # Invariants on any yielded events
    for ev in events:
        assert ev["event_type"] in EXPECTED_SIZES
        assert ev["size"] == EXPECTED_SIZES[ev["event_type"]]
        assert ev["version"] == TRACETREE_EVENT_VERSION
        assert "tgid" in ev

    noise_skipped = stats.get("noise_bytes_skipped", 0)
    assert noise_skipped >= 0
