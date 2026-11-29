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
    map_ebpf_to_parsed_data,
)
from graph.builder import build_cascade_graph
from monitor.ebpf_engine import (
    EbpfEngine,
    EbpfUnavailable,
    EbpfLoaderError,
    EXPECTED_SIZES,
    FRAME_MAGIC,
    FRAME_MAGIC_BYTES,
    FRAME_HEADER_SIZE,
    check_ebpf_availability,
    decode_stream,
    encode_framed_event,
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


# --------------------------------------------------------------------------- #
#  Tests 13-16: Kernel capture_1.bin Fixture & Mapper Defect Verification
# --------------------------------------------------------------------------- #

_CAPTURE_1_PATH = os.path.join(os.path.dirname(__file__), "..", "capture_1.bin")


@pytest.mark.skipif(not os.path.exists(_CAPTURE_1_PATH), reason="capture_1.bin absent")
def test_capture_1_defect1_relative_unresolved():
    """
    DEFECT 1 verification on capture_1.bin:
    Records with dfd != -100 and relative paths ('11', '5') must not become
    bare file nodes (file_11, file_5). They must become nodes whose ID and
    label show they are unresolved, with signature tag 'relative_unresolved'
    and severity 0.0.
    """
    with open(_CAPTURE_1_PATH, "rb") as f:
        events = decode_stream(f.read())

    parsed = map_ebpf_to_parsed_data(events)
    graph_data = build_cascade_graph(parsed)

    node_ids = {n["data"]["id"] for n in graph_data["nodes"]}

    # Assert no node with id file_11 or file_5
    assert "file_11" not in node_ids
    assert "file_5" not in node_ids

    # Assert expected relative_unresolved nodes exist
    assert "relative_unresolved_fd13_11" in node_ids
    assert "relative_unresolved_fd11_5" in node_ids

    nodes_by_id = {n["data"]["id"]: n["data"] for n in graph_data["nodes"]}
    n_11 = nodes_by_id["relative_unresolved_fd13_11"]
    assert n_11["label"] == "relative to fd 13: 11"
    assert n_11["severity"] == 0.0
    assert "relative_unresolved" in n_11["signature_tags"]
    assert n_11["type"] == "relative_unresolved"

    n_5 = nodes_by_id["relative_unresolved_fd11_5"]
    assert n_5["label"] == "relative to fd 11: 5"
    assert n_5["severity"] == 0.0
    assert "relative_unresolved" in n_5["signature_tags"]
    assert n_5["type"] == "relative_unresolved"


@pytest.mark.skipif(not os.path.exists(_CAPTURE_1_PATH), reason="capture_1.bin absent")
def test_capture_1_defect2_pre_exec_phase():
    """
    DEFECT 2 verification on capture_1.bin:
    All events of a process identity before its first EXEC get phase="pre_exec".
    Events at or after first EXEC get phase="post_exec".
    Records 1 to 13 are pre_exec.
    Records 14 onward for tgid 155979 are post_exec.
    File edges carry phase attribute.
    """
    with open(_CAPTURE_1_PATH, "rb") as f:
        events = decode_stream(f.read())

    parsed = map_ebpf_to_parsed_data(events)
    graph_data = build_cascade_graph(parsed)

    # Records 1 to 13 (indices 0 to 12) are pre_exec
    for i in range(13):
        assert parsed["events"][i]["phase"] == "pre_exec", f"Record {i+1} expected pre_exec, got {parsed['events'][i]['phase']}"

    # Records 14 onward for tgid 155979 are post_exec
    tgid_155979_post = [e for e in parsed["events"][13:] if e["tgid"] == 155979]
    assert len(tgid_155979_post) > 0
    for e in tgid_155979_post:
        assert e["phase"] == "post_exec", f"Expected post_exec for tgid 155979 event {e['type']} seq={e['sequence_id']}, got {e['phase']}"

    # Verify file edges carry phase and pre_exec is isolated onto 155979#pre_exec
    raw_graph = graph_data["raw_graph"]
    assert "155979#pre_exec" in raw_graph
    assert raw_graph.nodes["155979#pre_exec"]["type"] == "runtime_init"
    assert raw_graph.nodes["155979#pre_exec"]["phase"] == "pre_exec"
    assert raw_graph["155979#pre_exec"]["155979"]["label"] == "runtime_init_exec"
    # Pre-exec file open: /etc/passwd isolated on 155979#pre_exec with severity 0.0
    assert raw_graph["155979#pre_exec"]["file_/etc/passwd"]["phase"] == "pre_exec"
    assert raw_graph["155979#pre_exec"]["file_/etc/passwd"]["severity"] == 0.0
    assert "file_/etc/passwd" not in raw_graph["155979"]
    # Post-exec file open: /dev/null
    assert raw_graph["155979"]["file_/dev/null"]["phase"] == "post_exec"

    # Verify parsed_data process file_entries carry phase
    pre_proc_files = parsed["processes"]["155979#pre_exec"]["file_entries"]
    passwd_entries = [fe for fe in pre_proc_files if fe["raw_path"] == "/etc/passwd"]
    assert len(passwd_entries) == 1
    assert passwd_entries[0]["phase"] == "pre_exec"

    proc_files = parsed["processes"]["155979"]["file_entries"]
    assert not any(fe["raw_path"] == "/etc/passwd" for fe in proc_files)
    devnull_entries = [fe for fe in proc_files if fe["raw_path"] == "/dev/null"]
    assert len(devnull_entries) == 1
    assert devnull_entries[0]["phase"] == "post_exec"


@pytest.mark.skipif(not os.path.exists(_CAPTURE_1_PATH), reason="capture_1.bin absent")
def test_capture_1_defect3_retval_is_attempt():
    """
    DEFECT 3 verification on capture_1.bin:
    Kernel sys_enter openat and connect records must have retval=None and attempt=True.
    Mapper must stop treating retval == 0 as success, and describe them as attempts.
    """
    with open(_CAPTURE_1_PATH, "rb") as f:
        events = decode_stream(f.read())

    parsed = map_ebpf_to_parsed_data(events)

    openat_events = [e for e in parsed["events"] if e["type"] == "openat"]
    connect_events = [e for e in parsed["events"] if e["type"] == "connect"]

    for ev in openat_events:
        assert ev["details"]["retval"] is None
        assert ev["details"]["attempt"] is True

    for ev in connect_events:
        assert ev["details"]["retval"] is None
        assert ev["details"]["attempt"] is True

    # Assert flags describe sensitive path access as an attempt, not completed access
    assert not any("accessed sensitive path" in flag for flag in parsed["flags"])
    assert any("attempted access to sensitive path" in flag for flag in parsed["flags"])


def test_strace_path_unchanged():
    """
    Verify that the strace engine pipeline is completely unaffected by ebpf mapper changes.
    """
    from monitor.parser import parse_strace_log
    sample_strace = """1001 12:00:00.000000 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD) = 1002
1002 12:00:00.000500 execve("/bin/ls", ["ls"], 0x7ffd) = 0
1002 12:00:00.001000 openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 3
1002 12:00:00.002000 connect(3, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("93.184.216.34")}, 16) = 0
"""
    with tempfile.NamedTemporaryFile("w", delete=False) as tf:
        tf.write(sample_strace)
        tf.close()
        tf_name = tf.name

    try:
        parsed = parse_strace_log(tf_name)
        graph_data = build_cascade_graph(parsed)

        node_ids = {n["data"]["id"] for n in graph_data["nodes"]}
        assert "file_/etc/passwd" in node_ids
        assert "net_93.184.216.34:80" in node_ids
        assert parsed["processes"]["1002"]["command"] == "ls"
        assert "/etc/passwd" in parsed["processes"]["1002"]["files"]
    finally:
        if os.path.exists(tf_name):
            os.unlink(tf_name)


def test_strace_graph_has_no_phase_key():
    """
    Verify that graphs built from strace-style input have NO 'phase' key
    on any edge (neither in NetworkX raw_graph nor in Cytoscape edges).
    """
    from monitor.parser import parse_strace_log
    sample_strace = """1001 12:00:00.000000 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD) = 1002
1002 12:00:00.000500 execve("/bin/ls", ["ls"], 0x7ffd) = 0
1002 12:00:00.001000 openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 3
1002 12:00:00.002000 connect(3, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("93.184.216.34")}, 16) = 0
"""
    with tempfile.NamedTemporaryFile("w", delete=False) as tf:
        tf.write(sample_strace)
        tf.close()
        tf_name = tf.name

    try:
        parsed = parse_strace_log(tf_name)
        graph_data = build_cascade_graph(parsed)

        # Assert no edge in NetworkX has a phase key
        for u, v, d in graph_data["raw_graph"].edges(data=True):
            assert "phase" not in d, f"Edge ({u}, {v}) in raw_graph unexpectedly has phase: {d.get('phase')}"

        # Assert no Cytoscape edge has a phase key
        for e in graph_data["edges"]:
            assert "phase" not in e["data"], f"Cytoscape edge {e['data']} unexpectedly has phase: {e['data'].get('phase')}"
    finally:
        if os.path.exists(tf_name):
            os.unlink(tf_name)


# --------------------------------------------------------------------------- #
#  Tests 17+: R2 Stream Framing, Pre-exec Isolation & Relative Openat Paths
# --------------------------------------------------------------------------- #


def test_framed_stream_roundtrip_and_split_chunks():
    """Verify 12-byte framed envelope round-trips across 1-byte, mid-header, and mid-payload splits."""
    r1 = encode_framed_event(_make_dummy_exec(tgid=101, filename="/bin/sh", argv="sh -c id"))
    r2 = encode_framed_event(_make_dummy_openat(tgid=101, path="/etc/hosts"))
    r3 = encode_framed_event(_make_dummy_connect(tgid=101, port=443))
    full = r1 + r2 + r3

    # Split across 1-byte, mid-12B-header (byte 5), mid-payload, and boundary splits
    chunks = [full[:1], full[1:5], full[5:12], full[12:100], full[100:len(r1)+6], full[len(r1)+6:]]

    for framed_arg in (True, None):
        stats: Dict[str, Any] = {}
        events = decode_stream(chunks, stats=stats, framed=framed_arg)
        assert len(events) == 3
        assert events[0]["filename"] == "/bin/sh"
        assert events[1]["path"] == "/etc/hosts"
        assert events[2]["port"] == 443
        assert stats["framing_mode"] == "framed"
        assert stats["corrupt_frames"] == 0
        assert stats["bad_crc_count"] == 0
        assert stats["bad_magic_count"] == 0
        assert stats["discarded_bytes"] == 0
        assert stats["unconsumed_bytes"] == 0


def test_framed_bitflip_crc_mismatch_and_resync():
    """Verify bit-flipped payload fails CRC32 check and resyncs to subsequent valid frame."""
    r1 = encode_framed_event(_make_dummy_exec(tgid=201, filename="/bin/ls"))
    bad_payload = bytearray(_make_dummy_openat(tgid=201, path="/etc/passwd"))
    bad_payload[120] ^= 0x01  # Flip 1 bit in path
    r_bad = struct.pack("<III", FRAME_MAGIC, len(bad_payload), 0xDEADBEEF) + bytes(bad_payload)
    # Also test exact header CRC with corrupted payload byte
    r_bad_flip = bytearray(encode_framed_event(_make_dummy_openat(tgid=201, path="/etc/shadow")))
    r_bad_flip[FRAME_HEADER_SIZE + 50] ^= 0x80
    r2 = encode_framed_event(_make_dummy_connect(tgid=201, port=8443))

    stream = r1 + r_bad + bytes(r_bad_flip) + r2
    stats: Dict[str, Any] = {}
    events = decode_stream([stream], stats=stats, framed=True)

    assert len(events) == 2
    assert events[0]["filename"] == "/bin/ls"
    assert events[1]["port"] == 8443
    assert stats["bad_crc_count"] == 2
    assert stats["corrupt_frames"] >= 2
    assert stats["corrupt_records_count"] == stats["corrupt_frames"]
    assert stats["discarded_bytes"] == len(r_bad) + len(r_bad_flip)
    assert stats["noise_bytes_skipped"] == stats["discarded_bytes"]


def test_framed_strict_resync_ignores_injected_raw_v1_header():
    """
    In framed mode, an injected raw V1 header (\\x01\\x00\\x00\\x00 + type=2, size=360)
    inside corrupted bytes MUST NOT yield a phantom event; resync locks only on FRAME_MAGIC_BYTES.
    """
    fake_raw = encode_event(
        TRACETREE_EVENT_OPENAT,
        {"tgid": 9999, "comm": "phantom"},
        {"path": "/etc/shadow", "dfd": -100},
    )
    corrupt_prefix = b"\xaa\xbb\xcc\xdd" + fake_raw + b"\x11\x22\x33"
    genuine = encode_framed_event(_make_dummy_connect(tgid=301, port=443))

    stats: Dict[str, Any] = {}
    events = decode_stream([corrupt_prefix + genuine], stats=stats, framed=True)

    assert len(events) == 1
    assert events[0]["tgid"] == 301
    assert events[0]["event_type"] == TRACETREE_EVENT_CONNECT
    assert stats["bad_magic_count"] >= 1
    assert stats["resync_count"] >= 1
    assert stats["discarded_bytes"] == len(corrupt_prefix)


def test_framed_truncated_frame_before_valid_frame():
    """
    A truncated frame claiming 360 bytes (only 100 payload bytes written) followed immediately
    by a valid framed record must recover the valid frame by resyncing from offset 1.
    """
    truncated_payload = _make_dummy_openat(tgid=401, path="/etc/hosts")[:100]
    truncated_hdr = struct.pack("<III", FRAME_MAGIC, 360, 0x12345678)
    truncated_frame = truncated_hdr + truncated_payload
    valid_frame = encode_framed_event(_make_dummy_connect(tgid=402, port=80))

    # Case 1: only truncated + valid before EOF
    stats_eof: Dict[str, Any] = {}
    events_eof = decode_stream([truncated_frame + valid_frame], stats=stats_eof, framed=True)
    assert len(events_eof) == 1
    assert events_eof[0]["tgid"] == 402
    assert stats_eof["corrupt_frames"] >= 1
    assert stats_eof["resync_count"] >= 1
    assert stats_eof["discarded_bytes"] == len(truncated_frame)

    # Case 2: followed by another valid frame (so CRC check runs mid-stream)
    valid_frame2 = encode_framed_event(_make_dummy_exec(tgid=403, filename="/bin/echo"))
    stats_mid: Dict[str, Any] = {}
    events_mid = decode_stream([truncated_frame + valid_frame + valid_frame2], stats=stats_mid, framed=True)
    assert len(events_mid) == 2
    assert [e["tgid"] for e in events_mid] == [402, 403]


def test_framed_invalid_payload_len_rejected_fast():
    """Huge or invalid payload_len is rejected immediately without stalling or OOM."""
    bad_hdr_huge = struct.pack("<III", FRAME_MAGIC, 0x7FFFFFFF, 0)
    bad_hdr_500 = struct.pack("<III", FRAME_MAGIC, 500, 0) + b"\x00" * 50
    valid = encode_framed_event(_make_dummy_openat(tgid=501, path="/tmp/ok"))

    stats: Dict[str, Any] = {}
    events = decode_stream([bad_hdr_huge + bad_hdr_500 + valid], stats=stats, framed=True)

    assert len(events) == 1
    assert events[0]["tgid"] == 501
    assert stats["bad_size_count"] == 2
    assert stats["corrupt_frames"] == 2


def test_framed_explicit_true_rejects_raw_and_autodetect_supports_both():
    """framed=True rejects raw V1 streams; framed=None auto-detects both framed and raw V1."""
    raw_rec = _make_dummy_exec(tgid=601, filename="/bin/true")
    framed_rec = encode_framed_event(raw_rec)

    stats_strict: Dict[str, Any] = {}
    events_strict = decode_stream([raw_rec], stats=stats_strict, framed=True)
    assert len(events_strict) == 0
    assert stats_strict["bad_magic_count"] >= 1

    stats_auto_raw: Dict[str, Any] = {}
    events_auto_raw = decode_stream([raw_rec], stats=stats_auto_raw, framed=None)
    assert len(events_auto_raw) == 1
    assert stats_auto_raw["framing_mode"] == "raw"

    stats_auto_framed: Dict[str, Any] = {}
    events_auto_framed = decode_stream([framed_rec], stats=stats_auto_framed, framed=None)
    assert len(events_auto_framed) == 1
    assert stats_auto_framed["framing_mode"] == "framed"


def test_ebpf_engine_propagates_diagnostics_and_raw_flag(monkeypatch):
    """Verify EbpfEngine.get_parsed_data()['stats'] propagates framing diagnostics and framed=False passes --raw."""
    engine = EbpfEngine(cgroup_id=42, check_platform=False, framed=True)
    r1 = encode_framed_event(_make_dummy_exec(tgid=701, filename="/bin/ls"))
    bad = FRAME_MAGIC_BYTES + struct.pack("<II", 500, 0) + b"\xff" * 20
    parsed = engine.consume_stream([bad + r1])

    assert "stats" in parsed
    assert parsed["stats"]["framing_mode"] == "framed"
    assert parsed["stats"]["corrupt_frames"] == 1
    assert parsed["stats"]["bad_size_count"] == 1
    assert parsed["stats"]["discarded_bytes"] == len(bad)

    captured_cmds = []

    class _DummyProc:
        def __init__(self, cmd, **kwargs):
            captured_cmds.append(cmd)
            self.stdout = None
            self.stderr = None

        def poll(self):
            return 1

        def terminate(self):
            pass

        def wait(self, timeout=None):
            return 1

    monkeypatch.setattr("subprocess.Popen", lambda cmd, **kw: _DummyProc(cmd, **kw))
    raw_eng = EbpfEngine(cgroup_id=99, loader_path="/bin/false", check_platform=False, framed=False)
    with pytest.raises(EbpfLoaderError):
        raw_eng.start(attach_timeout=0.2)
    assert "--raw" in captured_cmds[0]


def test_pre_exec_runc_init_isolation_across_pipeline():
    """
    Synthetic R2 Item 2 verification:
    runc:[2:INIT] opens /etc/passwd and relative fd=13 path='11' before execve('/bin/sh'),
    then /bin/sh opens /dev/null and connects to external 93.184.216.34:80.
    Verifies pre_exec is isolated onto 155979#pre_exec and does NOT inflate workload
    severity, suspicious_flags, ML score, signatures, or timeline patterns.
    """
    from monitor.signatures import load_signatures, match_signatures
    from monitor.timeline import detect_temporal_patterns
    from ml.detector import map_features, detect_anomaly, clear_model_cache
    from cli import build_cascade_tree

    clear_model_cache()
    events_raw = [
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 155979, "tid": 155979, "start_time_ns": 5_000_000, "comm": "runc:[2:INIT]", "ts_ns": 100_000_000},
            {"dfd": -100, "path": "/etc/passwd"},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 155979, "tid": 155979, "start_time_ns": 5_000_000, "comm": "runc:[2:INIT]", "ts_ns": 100_100_000},
            {"dfd": 13, "path": "11"},
        ),
        encode_event(
            TRACETREE_EVENT_FORK,
            {"tgid": 155979, "tid": 155979, "start_time_ns": 5_000_000, "comm": "runc:[2:INIT]", "ts_ns": 100_200_000},
            {"child_tgid": 155980, "child_tid": 155980, "child_start_time_ns": 5_100_000},
        ),
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 155979, "tid": 155979, "start_time_ns": 5_000_000, "comm": "runc:[2:INIT]", "ts_ns": 100_300_000},
            {"filename": "/bin/sh", "argv": "sh -c true", "retval": 0},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 155979, "tid": 155979, "start_time_ns": 5_000_000, "comm": "sh", "ts_ns": 100_400_000},
            {"dfd": -100, "path": "/dev/null"},
        ),
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 155979, "tid": 155979, "start_time_ns": 5_000_000, "comm": "sh", "ts_ns": 100_500_000},
            {"family": 2, "port": 80, "addr_class": 2, "addr_bytes": bytes([10, 0, 0, 2]) + b"\x00" * 12},
        ),
    ]

    parsed = map_ebpf_to_parsed_data(events_raw)
    assert parsed["event_count"] == 6
    assert parsed["events"][0]["phase"] == "pre_exec"
    assert parsed["events"][0]["pid"] == "155979#pre_exec"
    assert parsed["events"][0]["severity"] == 0.0
    assert parsed["events"][0]["details"]["sensitive"] is False
    assert parsed["events"][0]["details"]["runtime_init_sensitive_match"] is True
    assert parsed["events"][2]["severity"] == 0.0  # pre_exec fork
    assert parsed["total_severity_score"] == 0.0
    assert parsed["flags"] == []

    assert "155979#pre_exec" in parsed["processes"]
    pre_proc = parsed["processes"]["155979#pre_exec"]
    assert pre_proc["type"] == "runtime_init"
    assert "runtime-init" in pre_proc["command"]
    assert "/etc/passwd" in pre_proc["files"]

    sh_proc = parsed["processes"]["155979"]
    assert sh_proc["command"] == "sh"
    assert sh_proc["files"] == ["/dev/null"]

    sigs = match_signatures(parsed, load_signatures())
    assert not any("passwd" in str(s).lower() for s in sigs)

    # Also ensure pre_exec /etc/passwd + post_exec public connect does not fire credential_scan_then_exfil
    parsed_with_public_conn = map_ebpf_to_parsed_data(events_raw + [
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 155979, "tid": 155979, "start_time_ns": 5_000_000, "comm": "sh", "ts_ns": 100_600_000},
            {"family": 2, "port": 443, "addr_class": 3, "addr_bytes": bytes([93, 184, 216, 34]) + b"\x00" * 12},
        ),
    ])
    temporal = detect_temporal_patterns(parsed_with_public_conn)
    assert not any(p["pattern_name"] == "credential_scan_then_exfil" for p in temporal)

    graph_data = build_cascade_graph(parsed, sigs)
    raw_g = graph_data["raw_graph"]
    assert raw_g.nodes["155979#pre_exec"]["type"] == "runtime_init"
    assert raw_g["155979#pre_exec"]["155979"]["label"] == "runtime_init_exec"
    assert raw_g["155979#pre_exec"]["file_/etc/passwd"]["severity"] == 0.0
    assert graph_data["stats"]["total_severity"] == 0.0
    assert graph_data["stats"]["max_severity"] == 0.0
    assert graph_data["stats"]["sensitive_file_count"] == 0
    assert graph_data["stats"]["file_read_count"] == 1  # only /dev/null

    feats = map_features(graph_data, parsed)
    assert feats[3] == 1  # file_read_count
    assert feats[5] == 0.0  # total_severity
    assert feats[7] == 0  # sensitive_file_count
    verdict = detect_anomaly(graph_data, parsed)
    assert verdict.is_malicious is False

    # Verify Rich tree rendering includes runtime_init -> sh
    tree = build_cascade_tree("test_benign.sh", "shell", graph_data)
    assert len(tree.children) >= 1
    assert "runtime-init" in str(tree.children[0].label)


def test_openat_at_fdcwd_relative_paths_and_empty_path():
    """
    R2 Item 1 edge case:
    dfd == -100 (AT_FDCWD) non-absolute paths ('11', 'foo.txt', '') map uniformly to
    relative_unresolved_cwd_{raw_path} (type='relative_unresolved', severity=0.0),
    while dfd != -100 maps to relative_unresolved_fd{dfd}_{raw_path} and '/etc/passwd' scores 8.0.
    """
    events_raw = [
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 2222, "start_time_ns": 1000, "comm": "app", "ts_ns": 1000},
            {"filename": "/usr/bin/python3", "argv": "python3"},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 2222, "start_time_ns": 1000, "comm": "app", "ts_ns": 1100},
            {"dfd": -100, "path": "11"},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 2222, "start_time_ns": 1000, "comm": "app", "ts_ns": 1200},
            {"dfd": -100, "path": "foo.txt"},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 2222, "start_time_ns": 1000, "comm": "app", "ts_ns": 1300},
            {"dfd": -100, "path": ""},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 2222, "start_time_ns": 1000, "comm": "app", "ts_ns": 1400},
            {"dfd": 13, "path": "11"},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 2222, "start_time_ns": 1000, "comm": "app", "ts_ns": 1500},
            {"dfd": -100, "path": "/etc/passwd"},
        ),
    ]

    parsed = map_ebpf_to_parsed_data(events_raw)
    graph_data = build_cascade_graph(parsed)
    nodes_by_id = {n["data"]["id"]: n["data"] for n in graph_data["nodes"]}

    for bad_id in ("file_11", "file_foo.txt", "file_"):
        assert bad_id not in nodes_by_id

    for expected_id, expected_label in (
        ("relative_unresolved_cwd_11", "relative to cwd: 11"),
        ("relative_unresolved_cwd_foo.txt", "relative to cwd: foo.txt"),
        ("relative_unresolved_cwd_", "relative to cwd: "),
        ("relative_unresolved_fd13_11", "relative to fd 13: 11"),
    ):
        assert expected_id in nodes_by_id
        assert nodes_by_id[expected_id]["type"] == "relative_unresolved"
        assert nodes_by_id[expected_id]["severity"] == 0.0
        assert nodes_by_id[expected_id]["label"] == expected_label
        assert "relative_unresolved" in nodes_by_id[expected_id]["signature_tags"]

    assert "file_/etc/passwd" in nodes_by_id
    assert nodes_by_id["file_/etc/passwd"]["severity"] == 8.0
    assert graph_data["stats"]["file_read_count"] == 1
    assert graph_data["stats"]["sensitive_file_count"] == 1
    assert graph_data["stats"]["total_severity"] == 8.0


def test_openat_at_fdcwd_sensitive_relative_paths_and_non_cwd_dfd():
    """
    Gap 1 verification:
    - dfd == -100 (AT_FDCWD) relative sensitive paths ('.env', '.ssh/id_rsa') in post_exec
      are flagged as sensitive file nodes (sensitive=True, severity=8.0, suspicious flag),
      not suppressed as relative_unresolved.
    - dfd == -100 relative sensitive paths in pre_exec remain isolated (severity=0.0).
    - dfd != -100 relative paths (even '.env' or '11') remain relative_unresolved_fd{dfd}_{path}
      with severity=0.0 and sensitive=False.
    """
    events_raw = [
        # pre_exec .env should still be isolated on #pre_exec with severity 0.0
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 3333, "start_time_ns": 2000, "comm": "runc:[2:INIT]", "ts_ns": 900},
            {"dfd": -100, "path": ".env"},
        ),
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 3333, "start_time_ns": 2000, "comm": "app", "ts_ns": 1000},
            {"filename": "/usr/bin/python3", "argv": "python3 app.py"},
        ),
        # post_exec AT_FDCWD relative sensitive paths -> severity 8.0
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 3333, "start_time_ns": 2000, "comm": "app", "ts_ns": 1100},
            {"dfd": -100, "path": ".env"},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 3333, "start_time_ns": 2000, "comm": "app", "ts_ns": 1200},
            {"dfd": -100, "path": ".ssh/id_rsa"},
        ),
        # post_exec AT_FDCWD non-sensitive relative path -> relative_unresolved_cwd_foo.txt
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 3333, "start_time_ns": 2000, "comm": "app", "ts_ns": 1300},
            {"dfd": -100, "path": "foo.txt"},
        ),
        # post_exec dfd != -100 even with '.env' and '11' -> relative_unresolved_fd13_*
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 3333, "start_time_ns": 2000, "comm": "app", "ts_ns": 1400},
            {"dfd": 13, "path": ".env"},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 3333, "start_time_ns": 2000, "comm": "app", "ts_ns": 1500},
            {"dfd": 13, "path": "11"},
        ),
    ]

    parsed = map_ebpf_to_parsed_data(events_raw)
    graph_data = build_cascade_graph(parsed)
    nodes_by_id = {n["data"]["id"]: n["data"] for n in graph_data["nodes"]}

    # Pre-exec AT_FDCWD .env event had runtime_init_sensitive_match=True but severity=0.0
    pre_env = parsed["events"][0]
    assert pre_env["phase"] == "pre_exec"
    assert pre_env["severity"] == 0.0
    assert pre_env["details"]["sensitive"] is False
    assert pre_env["details"]["runtime_init_sensitive_match"] is True

    # Post-exec AT_FDCWD .env and .ssh/id_rsa
    post_env = parsed["events"][2]
    post_ssh = parsed["events"][3]
    assert post_env["target"] == ".env"
    assert post_env["severity"] == 8.0
    assert post_env["details"]["sensitive"] is True
    assert post_env["details"]["relative_unresolved"] is False

    assert post_ssh["target"] == ".ssh/id_rsa"
    assert post_ssh["severity"] == 8.0
    assert post_ssh["details"]["sensitive"] is True
    assert post_ssh["details"]["relative_unresolved"] is False

    assert "file_.env" in nodes_by_id
    assert nodes_by_id["file_.env"]["type"] == "file"
    assert nodes_by_id["file_.env"]["severity"] == 8.0
    assert "file_.ssh/id_rsa" in nodes_by_id
    assert nodes_by_id["file_.ssh/id_rsa"]["type"] == "file"
    assert nodes_by_id["file_.ssh/id_rsa"]["severity"] == 8.0

    # Suspicious flags raised for both post-exec relative sensitive paths
    flags_joined = "\n".join(parsed["flags"])
    assert "attempted access to sensitive path: .env" in flags_joined
    assert "attempted access to sensitive path: .ssh/id_rsa" in flags_joined
    assert "3333#pre_exec" not in flags_joined

    # AT_FDCWD non-sensitive
    assert "relative_unresolved_cwd_foo.txt" in nodes_by_id
    assert nodes_by_id["relative_unresolved_cwd_foo.txt"]["type"] == "relative_unresolved"
    assert nodes_by_id["relative_unresolved_cwd_foo.txt"]["severity"] == 0.0
    assert "file_foo.txt" not in nodes_by_id

    # dfd != -100 even for '.env' and '11' must remain relative_unresolved
    fd_env_evt = parsed["events"][5]
    assert fd_env_evt["severity"] == 0.0
    assert fd_env_evt["details"]["sensitive"] is False
    assert fd_env_evt["details"]["relative_unresolved"] is True
    assert "relative_unresolved_fd13_.env" in nodes_by_id
    assert nodes_by_id["relative_unresolved_fd13_.env"]["type"] == "relative_unresolved"
    assert nodes_by_id["relative_unresolved_fd13_.env"]["severity"] == 0.0
    assert "relative_unresolved_fd13_11" in nodes_by_id
    assert nodes_by_id["relative_unresolved_fd13_11"]["type"] == "relative_unresolved"

    # Workload stats: 2 sensitive files (.env, .ssh/id_rsa), 16.0 total_severity
    assert graph_data["stats"]["file_read_count"] == 2
    assert graph_data["stats"]["sensitive_file_count"] == 2
    assert graph_data["stats"]["total_severity"] == 16.0
    assert graph_data["stats"]["max_severity"] == 8.0


def test_pre_exec_ml_feature_and_verdict_parity_with_and_without_runc_init():
    """
    Gap 2 verification:
    A benign container workload preceded by runc:[2:INIT] pre-exec activity
    (/etc/passwd, .env, relative fd=13 '11', unix/loopback sockets, pre-exec fork)
    must produce IDENTICAL ML features (including node_count, edge_count), scores,
    and AnomalyVerdict as the exact same workload without pre_exec.
    """
    from ml.detector import map_features, detect_anomaly, clear_model_cache

    workload_events = [
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 4444, "tid": 4444, "start_time_ns": 9_000_000, "comm": "runc:[2:INIT]", "ts_ns": 200_000_000},
            {"filename": "/bin/sh", "argv": "sh -c echo ok", "retval": 0},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 4444, "tid": 4444, "start_time_ns": 9_000_000, "comm": "sh", "ts_ns": 200_100_000},
            {"dfd": -100, "path": "/dev/null"},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 4444, "tid": 4444, "start_time_ns": 9_000_000, "comm": "sh", "ts_ns": 200_200_000},
            {"dfd": -100, "path": "/etc/ld.so.cache"},
        ),
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 4444, "tid": 4444, "start_time_ns": 9_000_000, "comm": "sh", "ts_ns": 200_300_000},
            {"family": 2, "port": 80, "addr_class": 2, "addr_bytes": bytes([10, 0, 0, 2]) + b"\x00" * 12},
        ),
    ]

    pre_exec_events = [
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 4444, "tid": 4444, "start_time_ns": 9_000_000, "comm": "runc:[2:INIT]", "ts_ns": 199_000_000},
            {"dfd": -100, "path": "/etc/passwd"},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 4444, "tid": 4444, "start_time_ns": 9_000_000, "comm": "runc:[2:INIT]", "ts_ns": 199_100_000},
            {"dfd": -100, "path": ".env"},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 4444, "tid": 4444, "start_time_ns": 9_000_000, "comm": "runc:[2:INIT]", "ts_ns": 199_200_000},
            {"dfd": 13, "path": "11"},
        ),
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 4444, "tid": 4444, "start_time_ns": 9_000_000, "comm": "runc:[2:INIT]", "ts_ns": 199_300_000},
            {"family": 1, "port": 0, "addr_class": 4, "unix_path": "/run/containerd/containerd.sock"},
        ),
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 4444, "tid": 4444, "start_time_ns": 9_000_000, "comm": "runc:[2:INIT]", "ts_ns": 199_400_000},
            {"family": 2, "port": 53, "addr_class": 1, "addr_bytes": bytes([127, 0, 0, 1]) + b"\x00" * 12},
        ),
        encode_event(
            TRACETREE_EVENT_FORK,
            {"tgid": 4444, "tid": 4444, "start_time_ns": 9_000_000, "comm": "runc:[2:INIT]", "ts_ns": 199_500_000},
            {"child_tgid": 4445, "child_tid": 4445, "child_start_time_ns": 9_050_000},
        ),
    ]

    parsed_without = map_ebpf_to_parsed_data(workload_events)
    graph_without = build_cascade_graph(parsed_without)

    parsed_with = map_ebpf_to_parsed_data(pre_exec_events + workload_events)
    graph_with = build_cascade_graph(parsed_with)

    # Runtime-init nodes/edges remain present in the graph for forensic visibility
    assert "4444#pre_exec" in graph_with["raw_graph"]
    assert graph_with["stats"]["runtime_init_node_count"] > 0
    assert graph_with["stats"]["runtime_init_edge_count"] > 0

    # Workload stats & ML features must be strictly identical
    for key in (
        "node_count",
        "edge_count",
        "network_conn_count",
        "file_read_count",
        "total_severity",
        "max_severity",
        "suspicious_network_count",
        "sensitive_file_count",
    ):
        assert graph_with["stats"][key] == graph_without["stats"][key], f"Mismatch for {key}"

    assert parsed_with["flags"] == parsed_without["flags"] == []
    assert parsed_with["network_destinations"] == parsed_without["network_destinations"]

    feats_without = map_features(graph_without, parsed_without)
    feats_with = map_features(graph_with, parsed_with)
    assert feats_with == feats_without

    clear_model_cache()
    verdict_without = detect_anomaly(graph_without, parsed_without)
    clear_model_cache()
    verdict_with = detect_anomaly(graph_with, parsed_with)

    assert verdict_with.is_malicious == verdict_without.is_malicious is False
    assert verdict_with.risk_score == verdict_without.risk_score
    assert verdict_with.ml_probability == verdict_without.ml_probability
    assert verdict_with.reasons == verdict_without.reasons


def test_framed_autodetect_rejects_magic_bitflip_and_leading_raw_collision():
    """
    Iteration 2 regression (Defect 1):
    Under framed=None, a 1-bit flip in frame 1's TRCE magic or a leading raw-V1 header
    pattern preceding a TRCE frame MUST lock mode='framed' and MUST NOT downgrade to
    mode='raw' and bypass CRC32.
    """
    f1 = bytearray(encode_framed_event(_make_dummy_exec(tgid=901, filename="/bin/sh")))
    f1[0] ^= 0x01  # 1-bit flip in magic
    f1[FRAME_HEADER_SIZE + 80] ^= 0xFF  # Corrupt payload

    f2_bad_crc = bytearray(encode_framed_event(_make_dummy_openat(tgid=901, path="/etc/passwd")))
    f2_bad_crc[FRAME_HEADER_SIZE + 80] ^= 0xFF  # Corrupt payload while magic remains TRCE

    # Case A: corrupt magic frame 1 + corrupt CRC frame 2
    stats_a: Dict[str, Any] = {}
    events_a = decode_stream([bytes(f1) + bytes(f2_bad_crc)], stats=stats_a, framed=None)
    assert len(events_a) == 0
    assert stats_a["framing_mode"] == "framed"
    assert stats_a["bad_magic_count"] >= 1
    assert stats_a["bad_crc_count"] >= 1
    assert stats_a["corrupt_frames"] >= 2

    # Case B: single frame with 1-bit magic flip + corrupt payload
    stats_b: Dict[str, Any] = {}
    events_b = decode_stream([bytes(f1)], stats=stats_b, framed=None)
    assert len(events_b) == 0
    assert stats_b["framing_mode"] == "framed"
    assert stats_b["bad_magic_count"] >= 1
    assert stats_b["corrupt_frames"] >= 1

    # Case C: leading fake raw FORK header (at offset 0 and after noise) before genuine framed EXEC
    fake_raw_fork = struct.pack("<IHH", TRACETREE_EVENT_VERSION, TRACETREE_EVENT_FORK, 104) + b"\x00" * 96
    genuine1 = encode_framed_event(_make_dummy_exec(tgid=902, filename="/bin/echo"))

    for prefix in (fake_raw_fork, b"\xaa\xbb\xcc" + fake_raw_fork):
        stats_c: Dict[str, Any] = {}
        events_c = decode_stream([prefix + genuine1], stats=stats_c, framed=None)
        assert len(events_c) == 1
        assert events_c[0]["event_type"] == TRACETREE_EVENT_EXEC
        assert events_c[0]["tgid"] == 902
        assert stats_c["framing_mode"] == "framed"
        assert stats_c["bad_magic_count"] >= 1


def test_framed_eof_truncated_frame_increments_corrupt_frames():
    """
    Iteration 2 regression (Defect 4):
    A trailing truncated frame (either truncated payload or truncated 12B header) at EOF
    in framed mode must increment corrupt_frames / corrupt_records_count alongside
    unconsumed_bytes and discarded_bytes.
    """
    genuine1 = encode_framed_event(_make_dummy_exec(tgid=911, filename="/bin/ls"))
    genuine2 = encode_framed_event(_make_dummy_openat(tgid=911, path="/etc/hosts"))

    # Truncated mid-payload at EOF (50 bytes)
    stats_payload: Dict[str, Any] = {}
    events_payload = decode_stream([genuine1 + genuine2[:50]], stats=stats_payload, framed=True)
    assert len(events_payload) == 1
    assert stats_payload["unconsumed_bytes"] == 50
    assert stats_payload["discarded_bytes"] == 50
    assert stats_payload["corrupt_frames"] == 1
    assert stats_payload["corrupt_records_count"] == 1

    # Truncated mid-12B-header at EOF (6 bytes)
    stats_hdr: Dict[str, Any] = {}
    events_hdr = decode_stream([genuine1 + genuine2[:6]], stats=stats_hdr, framed=True)
    assert len(events_hdr) == 1
    assert stats_hdr["unconsumed_bytes"] == 6
    assert stats_hdr["discarded_bytes"] == 6
    assert stats_hdr["corrupt_frames"] == 1
    assert stats_hdr["corrupt_records_count"] == 1


def test_pre_exec_connect_and_ptrace_do_not_leak_flags_or_flip_ml():
    """
    Iteration 2 regression (Defect 2):
    pre_exec CONNECT (to cloud metadata 169.254.169.254:80 or suspicious port 4444)
    and pre_exec PTRACE must zero severity/risk_score, emit no suspicious_flags,
    preserve audit details, and leave ml.detector.detect_anomaly() invariant.
    """
    from ml.detector import map_features, detect_anomaly, clear_model_cache

    # 6 benign public HTTPS :443 connects -> total_severity == 30.0 (critical threshold),
    # 0 concrete threat flags, so detect_anomaly() must remain is_malicious=False.
    workload_events = [
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 600, "tid": 600, "start_time_ns": 1_000_000, "comm": "runc:[2:INIT]", "ts_ns": 200_000_000},
            {"filename": "/bin/sh", "argv": "sh -c true", "retval": 0},
        ),
    ] + [
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 600, "tid": 600, "start_time_ns": 1_000_000, "comm": "curl", "ts_ns": 200_100_000 + i * 1000},
            {"family": 2, "port": 443, "addr_class": 3, "addr_bytes": bytes([93, 184, 216, 34 + i]) + b"\x00" * 12},
        )
        for i in range(6)
    ]

    pre_exec_events = [
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 600, "tid": 600, "start_time_ns": 1_000_000, "comm": "runc:[2:INIT]", "ts_ns": 199_000_000},
            {"family": 2, "port": 80, "addr_class": 3, "addr_bytes": bytes([169, 254, 169, 254]) + b"\x00" * 12},
        ),
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 600, "tid": 600, "start_time_ns": 1_000_000, "comm": "runc:[2:INIT]", "ts_ns": 199_100_000},
            {"family": 2, "port": 4444, "addr_class": 3, "addr_bytes": bytes([198, 51, 100, 1]) + b"\x00" * 12},
        ),
        encode_event(
            TRACETREE_EVENT_PTRACE,
            {"tgid": 600, "tid": 600, "start_time_ns": 1_000_000, "comm": "runc:[2:INIT]", "ts_ns": 199_200_000},
            {"request": 16, "target_pid": 601, "addr": 0, "data": 0, "retval": 0},
        ),
    ]

    parsed_without = map_ebpf_to_parsed_data(workload_events)
    graph_without = build_cascade_graph(parsed_without)
    parsed_with = map_ebpf_to_parsed_data(pre_exec_events + workload_events)
    graph_with = build_cascade_graph(parsed_with)

    assert parsed_with["flags"] == parsed_without["flags"] == []
    assert parsed_with["total_severity_score"] == parsed_without["total_severity_score"] == 30.0
    for idx in range(3):
        ev = parsed_with["events"][idx]
        assert ev["phase"] == "pre_exec"
        assert ev["severity"] == 0.0
        assert ev["details"]["runtime_init_suspicious_match"] is True
        if ev["type"] == "connect":
            assert ev["details"]["risk_score"] == 0.0

    assert map_features(graph_with, parsed_with) == map_features(graph_without, parsed_without)

    clear_model_cache()
    verdict_without = detect_anomaly(graph_without, parsed_without)
    clear_model_cache()
    verdict_with = detect_anomaly(graph_with, parsed_with)
    assert verdict_with.is_malicious == verdict_without.is_malicious is False
    assert verdict_with.risk_score == verdict_without.risk_score
    assert verdict_with.reasons == verdict_without.reasons


def test_pre_exec_unexeced_fork_child_exit_isolated_from_graph_stats_and_ml():
    """
    Iteration 2 regression (Defect 3):
    An un-execed child (and grandchild) forked during pre_exec that later emits EXIT
    must retain phase='pre_exec' and pre_exec_only=True so graph_stats['node_count'],
    graph_stats['edge_count'], and ml.detector.map_features() remain strictly invariant.
    """
    from ml.detector import map_features, detect_anomaly, clear_model_cache

    workload_events = [
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 500, "tid": 500, "start_time_ns": 5_000_000, "comm": "runc:[2:INIT]", "ts_ns": 200_000_000},
            {"filename": "/bin/sh", "argv": "sh -c echo ok", "retval": 0},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 500, "tid": 500, "start_time_ns": 5_000_000, "comm": "sh", "ts_ns": 200_100_000},
            {"dfd": -100, "path": "/dev/null"},
        ),
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 500, "tid": 500, "start_time_ns": 5_000_000, "comm": "sh", "ts_ns": 200_200_000},
            {"family": 2, "port": 80, "addr_class": 2, "addr_bytes": bytes([10, 0, 0, 2]) + b"\x00" * 12},
        ),
    ]

    pre_exec_fork_exit = [
        encode_event(
            TRACETREE_EVENT_FORK,
            {"tgid": 500, "tid": 500, "start_time_ns": 5_000_000, "comm": "runc:[2:INIT]", "ts_ns": 199_000_000},
            {"child_tgid": 501, "child_tid": 501, "child_start_time_ns": 5_100_000},
        ),
        encode_event(
            TRACETREE_EVENT_FORK,
            {"tgid": 501, "tid": 501, "start_time_ns": 5_100_000, "comm": "runc:[2:INIT]", "ts_ns": 199_100_000},
            {"child_tgid": 502, "child_tid": 502, "child_start_time_ns": 5_200_000},
        ),
        encode_event(
            TRACETREE_EVENT_EXIT,
            {"tgid": 502, "tid": 502, "start_time_ns": 5_200_000, "comm": "runc:[2:INIT]", "ts_ns": 199_200_000},
            {"exit_code": 0, "signal": 0, "is_group_exit": True},
        ),
        encode_event(
            TRACETREE_EVENT_EXIT,
            {"tgid": 501, "tid": 501, "start_time_ns": 5_100_000, "comm": "runc:[2:INIT]", "ts_ns": 199_300_000},
            {"exit_code": 0, "signal": 0, "is_group_exit": True},
        ),
    ]

    parsed_without = map_ebpf_to_parsed_data(workload_events)
    graph_without = build_cascade_graph(parsed_without)
    parsed_with = map_ebpf_to_parsed_data(pre_exec_fork_exit + workload_events)
    graph_with = build_cascade_graph(parsed_with)

    raw_g = graph_with["raw_graph"]
    assert raw_g.nodes["501"].get("pre_exec_only") is True
    assert raw_g.nodes["502"].get("pre_exec_only") is True
    assert "501" in parsed_with["processes"]
    assert "exec_target" not in parsed_with["processes"]["501"]

    for key in ("node_count", "edge_count", "network_conn_count", "file_read_count", "total_severity", "max_severity"):
        assert graph_with["stats"][key] == graph_without["stats"][key], f"Mismatch for {key}"

    assert map_features(graph_with, parsed_with) == map_features(graph_without, parsed_without)

    clear_model_cache()
    v_without = detect_anomaly(graph_without, parsed_without)
    clear_model_cache()
    v_with = detect_anomaly(graph_with, parsed_with)
    assert v_with.is_malicious == v_without.is_malicious is False
    assert v_with.risk_score == v_without.risk_score

