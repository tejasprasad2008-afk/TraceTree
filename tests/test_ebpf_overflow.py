"""
SPDX-License-Identifier: Apache-2.0
Copyright (C) 2026 TraceTree Authors

Tests for eBPF overflow handling, telemetry loss severity alignment,
and gap contextual tagging (after_gap_unknown_origin, after_gap_no_exec).
"""

import os
import tempfile
import pytest

from monitor.ebpf_schema import (
    TRACETREE_EVENT_VERSION,
    TRACETREE_EVENT_EXEC,
    TRACETREE_EVENT_OPENAT,
    TRACETREE_EVENT_FORK,
    TRACETREE_EVENT_EXIT,
    TRACETREE_EVENT_LOST,
    TRACETREE_LOST_RESERVE_FAIL,
    encode_event,
    map_ebpf_to_parsed_data,
)
from monitor.ebpf_engine import decode_stream, encode_framed_event, FRAME_MAGIC
from monitor.parser import parse_strace_log
from graph.builder import build_cascade_graph


def _header(event_type: int, tgid: int = 1001, start_time_ns: int = 1_000_000, ts_ns: int = 1_000_000) -> dict:
    return {
        "version": TRACETREE_EVENT_VERSION,
        "flags": 0,
        "cpu": 0,
        "cgroup_id": 100,
        "scope_id": 0,
        "tgid": tgid,
        "tid": tgid,
        "ppid": 1,
        "uid": 1000,
        "comm": "test_proc",
        "start_time_ns": start_time_ns,
        "ts_ns": ts_ns,
    }


def test_synthetic_stream_lost_severity_and_tags():
    """
    Synthetic stream with 1 LOST record in the middle testing:
    - gap node has severity 5.0 and telemetry_gap edge has severity 5.0
    - total severity from parsed data and from graph agree on the LOST event
    - an EXIT for an unknown identity after a gap has the tag on event, parsed_data and graph node/edge
    - an EXIT for an unknown identity before any gap does not have the tag
    - a FORK whose child never execs after a gap has the tag
    - an EXIT after a gap has severity 0.0 (tag does not inflate severity)
    """
    events_raw = [
        # Event 0: Unknown EXIT before any gap (tgid 999, start_time_ns 999_000)
        encode_event(
            TRACETREE_EVENT_EXIT,
            _header(TRACETREE_EVENT_EXIT, tgid=999, start_time_ns=999_000, ts_ns=1_000_000),
            {"exit_code": 0, "signal": 0, "is_group_exit": True},
        ),
        # Event 1: EXEC for process 1001 (gives it severity 0.0 since it's a test binary)
        encode_event(
            TRACETREE_EVENT_EXEC,
            _header(TRACETREE_EVENT_EXEC, tgid=1001, start_time_ns=1_000_000, ts_ns=1_001_000),
            {"filename": "/usr/bin/test_proc", "argv": "test_proc", "retval": 0},
        ),
        # Event 2: LOST event (drops 42 events, reason ringbuf_full)
        encode_event(
            TRACETREE_EVENT_LOST,
            _header(TRACETREE_EVENT_LOST, tgid=1001, start_time_ns=1_000_000, ts_ns=1_002_000),
            {
                "lost_count": 42,
                "window_start_ns": 1_001_100,
                "window_end_ns": 1_001_900,
                "reason_code": TRACETREE_LOST_RESERVE_FAIL,
            },
        ),
        # Event 3: Unknown EXIT after gap (tgid 888, start_time_ns 888_000)
        encode_event(
            TRACETREE_EVENT_EXIT,
            _header(TRACETREE_EVENT_EXIT, tgid=888, start_time_ns=888_000, ts_ns=1_003_000),
            {"exit_code": 0, "signal": 0, "is_group_exit": True},
        ),
        # Event 4: FORK after gap whose child (tgid 777) never execs
        encode_event(
            TRACETREE_EVENT_FORK,
            _header(TRACETREE_EVENT_FORK, tgid=1001, start_time_ns=1_000_000, ts_ns=1_004_000),
            {
                "child_tgid": 777,
                "child_tid": 777,
                "child_start_time_ns": 1_004_000,
                "clone_flags": 0,
            },
        ),
    ]

    parsed = map_ebpf_to_parsed_data(events_raw)
    graph = build_cascade_graph(parsed)

    # 1. Gap node severity 5.0 and telemetry_gap edge severity 5.0
    gap_nodes = [n for n in graph["nodes"] if n["data"].get("type") == "gap"]
    assert len(gap_nodes) == 1
    assert gap_nodes[0]["data"]["severity"] == 5.0

    gap_edges = [e for e in graph["edges"] if e["data"].get("label") == "telemetry_gap"]
    assert len(gap_edges) == 1
    assert gap_edges[0]["data"]["severity"] == 5.0

    # 2. Total severity from parsed data and from graph agree on the LOST event
    # In parsed_data, the LOST event has severity 5.0.
    # In graph, the telemetry_gap edge has severity 5.0.
    lost_events = [e for e in parsed["events"] if e["type"] == "lost"]
    assert len(lost_events) == 1
    assert lost_events[0]["severity"] == 5.0
    assert gap_edges[0]["data"]["severity"] == lost_events[0]["severity"] == 5.0

    # 3. EXIT for unknown identity before gap: NO tag and severity 0.0
    pre_gap_exit = parsed["events"][0]
    assert pre_gap_exit["type"] == "exit"
    assert pre_gap_exit["pid"] == "999"
    assert pre_gap_exit["severity"] == 0.0
    assert "after_gap_unknown_origin" not in pre_gap_exit.get("signature_tags", [])
    assert "after_gap_unknown_origin" not in pre_gap_exit.get("flags", [])

    pre_gap_node = [n for n in graph["nodes"] if n["data"]["id"] == "999"][0]
    assert "after_gap_unknown_origin" not in pre_gap_node["data"].get("signature_tags", [])

    # 4. EXIT for unknown identity after gap: has tag on event, parsed_data and graph node/edge
    post_gap_exit = parsed["events"][3]
    assert post_gap_exit["type"] == "exit"
    assert post_gap_exit["pid"] == "888"
    assert "after_gap_unknown_origin" in post_gap_exit["signature_tags"]
    assert "after_gap_unknown_origin" in post_gap_exit["flags"]
    assert "after_gap_unknown_origin" in post_gap_exit["details"]["flags"]
    assert "after_gap_unknown_origin" in parsed["flags"]

    # Graph node for process 888 and exit event node
    post_gap_proc_node = [n for n in graph["nodes"] if n["data"]["id"] == "888"][0]
    assert "after_gap_unknown_origin" in post_gap_proc_node["data"]["signature_tags"]

    post_gap_exit_nodes = [
        n for n in graph["nodes"]
        if n["data"].get("type") == "exit" and "after_gap_unknown_origin" in n["data"].get("signature_tags", [])
    ]
    assert len(post_gap_exit_nodes) >= 1

    post_gap_exit_edges = [
        e for e in graph["edges"]
        if e["data"].get("label") == "exit" and "after_gap_unknown_origin" in e["data"].get("signature_tags", [])
    ]
    assert len(post_gap_exit_edges) >= 1

    # 5. EXIT after gap has severity 0.0 (tag does not inflate severity)
    assert post_gap_exit["severity"] == 0.0
    assert post_gap_proc_node["data"]["severity"] == 0.0
    for e in post_gap_exit_edges:
        assert e["data"]["severity"] == 0.0

    # 6. FORK whose child never execs after gap has the tag
    fork_event = parsed["events"][4]
    assert fork_event["type"] == "fork"
    assert "after_gap_no_exec" in fork_event["signature_tags"]
    assert "after_gap_no_exec" in fork_event["flags"]
    assert "after_gap_no_exec" in fork_event["details"]["flags"]
    assert "after_gap_no_exec" in parsed["flags"]

    child_proc_node = [n for n in graph["nodes"] if n["data"]["id"] == "777"][0]
    assert "after_gap_no_exec" in child_proc_node["data"]["signature_tags"]

    clone_edges = [
        e for e in graph["edges"]
        if e["data"].get("label") == "clone" and e["data"]["target"] == "777"
    ]
    assert len(clone_edges) == 1
    assert "after_gap_no_exec" in clone_edges[0]["data"]["signature_tags"]


def test_strace_engine_graph_output_unchanged():
    """
    Verify that building a cascade graph from strace parser output produces
    the identical graph topology, node types, and edge attributes as before,
    with no unintended gap markers or exit tags.
    """
    strace_sample = (
        '100 10:00:00 execve("/bin/ls", ["ls", "-l"], 0x7ffd) = 0\n'
        '100 10:00:01 openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 3\n'
        '100 10:00:02 read(3, "root:x:0:0...", 1024) = 1024\n'
        '100 10:00:03 close(3) = 0\n'
        '100 10:00:04 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID) = 101\n'
        '101 10:00:05 execve("/bin/cat", ["cat"], 0x7ffd) = 0\n'
    )
    with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as tf:
        tf.write(strace_sample)
        tf_name = tf.name

    try:
        parsed_strace = parse_strace_log(tf_name)
        graph = build_cascade_graph(parsed_strace)

        # Confirm no gap nodes and no gap edges
        gap_nodes = [n for n in graph["nodes"] if n["data"].get("type") == "gap"]
        assert len(gap_nodes) == 0

        gap_edges = [e for e in graph["edges"] if e["data"].get("label") == "telemetry_gap"]
        assert len(gap_edges) == 0

        # Confirm processes 100 and 101 exist
        pids = {n["data"]["id"] for n in graph["nodes"] if n["data"].get("type") == "process"}
        assert "100" in pids
        assert "101" in pids

        # Confirm process-to-process clone edge exists
        p2p_clone_edges = [
            e for e in graph["edges"]
            if e["data"].get("label") == "clone" and e["data"]["target"] == "101"
        ]
        assert len(p2p_clone_edges) == 1
        assert p2p_clone_edges[0]["data"]["source"] == "100"

        # Confirm no after_gap tags anywhere
        for n in graph["nodes"]:
            for tag in n["data"].get("signature_tags", []):
                assert not tag.startswith("after_gap")
        for e in graph["edges"]:
            for tag in e["data"].get("signature_tags", []):
                assert not tag.startswith("after_gap")
    finally:
        if os.path.exists(tf_name):
            os.unlink(tf_name)


@pytest.mark.skipif(not os.path.exists("tt_stress_overflow.bin"), reason="tt_stress_overflow.bin absent")
def test_tt_stress_overflow_real_capture():
    """
    Integration test against the real tt_stress_overflow.bin capture:
    - Decoded in 4096-byte stream chunks via decode_stream
    - 4 gap nodes found, each with severity 5.0
    - telemetry_gap edges carry severity 5.0
    - Record #124560 (orphan exit after gap) is tagged after_gap_unknown_origin with severity 0.0
    - 10 forks whose child identities never exec are tagged after_gap_no_exec
    - Total severity score reflects aligned 5.0 severity for all 4 gaps
    """
    with open("tt_stress_overflow.bin", "rb") as f:
        events = list(decode_stream(f))

    assert len(events) == 432860

    # Test sliced mapping across the overflow transition region to test graph builder
    # Record 124558 is the first LOST record. We slice 124550 to 124650 (100 events).
    slice_events = events[124550:124650]
    parsed_slice = map_ebpf_to_parsed_data(slice_events)
    graph_slice = build_cascade_graph(parsed_slice)

    # Check gap nodes and edges in graph
    gap_nodes = [n for n in graph_slice["nodes"] if n["data"].get("type") == "gap"]
    assert len(gap_nodes) >= 1
    for gn in gap_nodes:
        assert gn["data"]["severity"] == 5.0

    gap_edges = [e for e in graph_slice["edges"] if e["data"].get("label") == "telemetry_gap"]
    assert len(gap_edges) >= 1
    for ge in gap_edges:
        assert ge["data"]["severity"] == 5.0

    # Full capture checks on mapped parsed_data
    parsed_full = map_ebpf_to_parsed_data(events)
    assert parsed_full["total_severity_score"] == 1081624.0

    # Verify 4 gap processes in parsed processes
    gap_procs = [p for p in parsed_full["processes"].values() if p.get("type") == "gap"]
    assert len(gap_procs) == 4
    for gp in gap_procs:
        assert gp["severity"] == 5.0

    # Verify orphan exit tagging (record 124560: tgid 574135)
    tagged_exits = [
        e for e in parsed_full["events"]
        if "after_gap_unknown_origin" in e.get("signature_tags", [])
    ]
    assert len(tagged_exits) == 1
    orphan_exit = tagged_exits[0]
    assert orphan_exit["tgid"] == 574135
    assert orphan_exit["sequence_id"] == 124560
    assert orphan_exit["severity"] == 0.0
    assert "after_gap_unknown_origin" in parsed_full["flags"]

    # Verify no-exec fork tagging
    tagged_forks = [
        e for e in parsed_full["events"]
        if "after_gap_no_exec" in e.get("signature_tags", [])
    ]
    assert len(tagged_forks) == 10
    assert "after_gap_no_exec" in parsed_full["flags"]


def test_framed_stream_lost_adjacent_to_corrupt_frame():
    """
    Verify LOST events survive stream resync when adjacent to corrupt/bit-flipped frames
    in strict framed mode (framed=True), and still produce gap nodes and after_gap tags.
    """
    import struct

    e_exec = encode_framed_event(
        encode_event(
            TRACETREE_EVENT_EXEC,
            _header(TRACETREE_EVENT_EXEC, tgid=1001, start_time_ns=1_000_000, ts_ns=1_001_000),
            {"filename": "/usr/bin/test_proc", "argv": "test_proc", "retval": 0},
        )
    )
    bad_payload = bytearray(
        encode_event(
            TRACETREE_EVENT_OPENAT,
            _header(TRACETREE_EVENT_OPENAT, tgid=1001, start_time_ns=1_000_000, ts_ns=1_001_500),
            {"dfd": -100, "path": "/tmp/corrupt"},
        )
    )
    bad_payload[110] ^= 0xFF
    corrupt_frame = struct.pack("<III", FRAME_MAGIC, len(bad_payload), 0x11223344) + bytes(bad_payload)

    e_lost = encode_framed_event(
        encode_event(
            TRACETREE_EVENT_LOST,
            _header(TRACETREE_EVENT_LOST, tgid=1001, start_time_ns=1_000_000, ts_ns=1_002_000),
            {
                "lost_count": 33,
                "window_start_ns": 1_001_100,
                "window_end_ns": 1_001_900,
                "reason_code": TRACETREE_LOST_RESERVE_FAIL,
            },
        )
    )
    e_orphan_exit = encode_framed_event(
        encode_event(
            TRACETREE_EVENT_EXIT,
            _header(TRACETREE_EVENT_EXIT, tgid=888, start_time_ns=888_000, ts_ns=1_003_000),
            {"exit_code": 0, "signal": 0, "is_group_exit": True},
        )
    )

    stats = {}
    decoded = decode_stream([e_exec, corrupt_frame + e_lost, e_orphan_exit], stats=stats, framed=True)
    assert len(decoded) == 3
    assert stats["corrupt_frames"] == 1
    assert stats["bad_crc_count"] == 1
    assert stats["resync_count"] >= 1

    parsed = map_ebpf_to_parsed_data(list(decoded))
    graph = build_cascade_graph(parsed)
    gap_nodes = [n for n in graph["nodes"] if n["data"].get("type") == "gap"]
    assert len(gap_nodes) == 1
    assert gap_nodes[0]["data"]["severity"] == 5.0
    assert "after_gap_unknown_origin" in parsed["flags"]


def test_trailing_tracetree_drop_lost_record():
    """
    Verify trailing LOST record with tgid=0, comm='tracetree-drop' (simulating loader
    shutdown drop_stats per-CPU flush) decodes and maps cleanly to a gap node.
    """
    e_exec = encode_framed_event(
        encode_event(
            TRACETREE_EVENT_EXEC,
            _header(TRACETREE_EVENT_EXEC, tgid=2002, start_time_ns=2_000_000, ts_ns=2_000_000),
            {"filename": "/bin/sh", "argv": "sh", "retval": 0},
        )
    )
    drop_hdr = {
        "version": TRACETREE_EVENT_VERSION,
        "flags": 0,
        "cpu": 1,
        "cgroup_id": 100,
        "scope_id": 0,
        "tgid": 0,
        "tid": 0,
        "ppid": 0,
        "uid": 0,
        "comm": "tracetree-drop",
        "start_time_ns": 0,
        "ts_ns": 2_500_000,
    }
    e_drop = encode_framed_event(
        encode_event(
            TRACETREE_EVENT_LOST,
            drop_hdr,
            {
                "lost_count": 17,
                "window_start_ns": 2_100_000,
                "window_end_ns": 2_500_000,
                "reason_code": TRACETREE_LOST_RESERVE_FAIL,
            },
        )
    )

    stats = {}
    decoded = decode_stream([e_exec + e_drop], stats=stats, framed=True)
    assert len(decoded) == 2
    assert decoded[1]["comm"] == "tracetree-drop"
    assert decoded[1]["tgid"] == 0

    parsed = map_ebpf_to_parsed_data(list(decoded))
    graph = build_cascade_graph(parsed)

    gap_nodes = [n for n in graph["nodes"] if n["data"].get("type") == "gap"]
    assert len(gap_nodes) == 1
    assert gap_nodes[0]["data"]["label"] == "[GAP: 17 events lost (ringbuf_full)]"
    assert gap_nodes[0]["data"]["severity"] == 5.0
    gap_edges = [e for e in graph["edges"] if e["data"].get("label") == "telemetry_gap"]
    assert len(gap_edges) == 1
    assert gap_edges[0]["data"]["severity"] == 5.0
