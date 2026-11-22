"""
SPDX-License-Identifier: Apache-2.0
Copyright (C) 2026 TraceTree Authors

Tests for eBPF event schema, ctypes binary layout, decoder, and parsed_data mapping.
"""

import ctypes
import os
import pytest
import shutil
import socket
import subprocess
from monitor.ebpf_schema import (
    TRACETREE_EVENT_VERSION,
    TRACETREE_EVENT_EXEC,
    TRACETREE_EVENT_OPENAT,
    TRACETREE_EVENT_CONNECT,
    TRACETREE_EVENT_PTRACE,
    TRACETREE_EVENT_EXIT,
    TRACETREE_EVENT_FORK,
    TRACETREE_EVENT_LOST,
    TRACETREE_FLAG_TRUNCATED,
    TRACETREE_ADDR_LOOPBACK,
    TRACETREE_ADDR_PRIVATE,
    TRACETREE_ADDR_PUBLIC,
    TRACETREE_ADDR_UNIX,
    TRACETREE_LOST_RESERVE_FAIL,
    TRACETREE_LOST_MEM_LIMIT,
    EventHeader,
    EventExec,
    EventOpenat,
    EventConnect,
    EventFork,
    EventPtrace,
    EventExit,
    EventLost,
    EbpfDecodeError,
    decode_event,
    encode_event,
    map_ebpf_to_parsed_data,
)
from graph.builder import build_cascade_graph


# --------------------------------------------------------------------------- #
#  Test 1: Byte Layout and Offset Alignment against ebpf/events.h
# --------------------------------------------------------------------------- #

def test_struct_sizes():
    """Verify ctypes struct byte sizes match ebpf/events.h _Static_assert."""
    assert ctypes.sizeof(EventHeader) == 80
    assert ctypes.sizeof(EventExec) == 856
    assert ctypes.sizeof(EventOpenat) == 360
    assert ctypes.sizeof(EventConnect) == 232
    assert ctypes.sizeof(EventFork) == 104
    assert ctypes.sizeof(EventPtrace) == 120
    assert ctypes.sizeof(EventExit) == 96
    assert ctypes.sizeof(EventLost) == 112


def test_struct_field_offsets():
    """Verify ctypes field offsets match ebpf/events.h _Static_assert offsets."""
    # Header offsets
    assert EventHeader.version.offset == 0
    assert EventHeader.event_type.offset == 4
    assert EventHeader.size.offset == 6
    assert EventHeader.flags.offset == 8
    assert EventHeader.cpu.offset == 12
    assert EventHeader.ts_ns.offset == 16
    assert EventHeader.start_time_ns.offset == 24
    assert EventHeader.cgroup_id.offset == 32
    assert EventHeader.scope_id.offset == 40
    assert EventHeader.tgid.offset == 48
    assert EventHeader.tid.offset == 52
    assert EventHeader.ppid.offset == 56
    assert EventHeader.uid.offset == 60
    assert EventHeader.comm.offset == 64

    # Payload offsets
    assert EventExec.retval.offset == 80
    assert EventExec.filename_len.offset == 84
    assert EventExec.argv_len.offset == 86
    assert EventExec.filename.offset == 88
    assert EventExec.argv.offset == 344

    assert EventOpenat.dfd.offset == 80
    assert EventOpenat.flags.offset == 84
    assert EventOpenat.mode.offset == 88
    assert EventOpenat.retval.offset == 92
    assert EventOpenat.path_len.offset == 96
    assert EventOpenat.path.offset == 100

    assert EventConnect.sockfd.offset == 80
    assert EventConnect.retval.offset == 84
    assert EventConnect.family.offset == 88
    assert EventConnect.port.offset == 90
    assert EventConnect.addr_class.offset == 92
    assert EventConnect.addr.offset == 96
    assert EventConnect.unix_path_len.offset == 112
    assert EventConnect.unix_path.offset == 120

    assert EventFork.child_tgid.offset == 80
    assert EventFork.child_tid.offset == 84
    assert EventFork.child_start_time_ns.offset == 88
    assert EventFork.clone_flags.offset == 96

    assert EventPtrace.request.offset == 80
    assert EventPtrace.target_pid.offset == 88
    assert EventPtrace.addr.offset == 96
    assert EventPtrace.data.offset == 104
    assert EventPtrace.retval.offset == 112

    assert EventExit.exit_code.offset == 80
    assert EventExit.signal.offset == 84
    assert EventExit.is_group_exit.offset == 88

    assert EventLost.lost_count.offset == 80
    assert EventLost.window_start_ns.offset == 88
    assert EventLost.window_end_ns.offset == 96
    assert EventLost.reason_code.offset == 104


# --------------------------------------------------------------------------- #
#  Test 2: Round-Trip Serialization & Decoding for Every Event Type
# --------------------------------------------------------------------------- #

def _sample_header(event_type: int) -> dict:
    return {
        "version": TRACETREE_EVENT_VERSION,
        "flags": 0,
        "cpu": 3,
        "ts_ns": 1_700_000_000_123_456,
        "start_time_ns": 1_700_000_000_000_000,
        "cgroup_id": 123456789012345,
        "scope_id": 42,
        "tgid": 1001,
        "tid": 1001,
        "ppid": 1,
        "uid": 1000,
        "comm": "python3",
    }


def test_roundtrip_exec():
    header = _sample_header(TRACETREE_EVENT_EXEC)
    payload = {
        "retval": 0,
        "filename": "/usr/bin/curl",
        "argv": "curl -s https://example.com",
    }
    raw = encode_event(TRACETREE_EVENT_EXEC, header, payload)
    assert len(raw) == 856

    decoded = decode_event(raw)
    assert decoded["version"] == 1
    assert decoded["event_type"] == TRACETREE_EVENT_EXEC
    assert decoded["event_name"] == "execve"
    assert decoded["cpu"] == 3
    assert decoded["tgid"] == 1001
    assert decoded["comm"] == "python3"
    assert decoded["filename"] == "/usr/bin/curl"
    assert decoded["argv"] == "curl -s https://example.com"
    assert decoded["retval"] == 0
    assert not decoded["is_truncated"]


def test_roundtrip_openat():
    header = _sample_header(TRACETREE_EVENT_OPENAT)
    payload = {
        "dfd": -100,
        "flags": 0o0,  # O_RDONLY
        "mode": 0,
        "retval": 4,
        "path": "/etc/shadow",
    }
    raw = encode_event(TRACETREE_EVENT_OPENAT, header, payload)
    assert len(raw) == 360

    decoded = decode_event(raw)
    assert decoded["event_type"] == TRACETREE_EVENT_OPENAT
    assert decoded["dfd"] == -100
    assert decoded["retval"] == 4
    assert decoded["path"] == "/etc/shadow"


def test_roundtrip_connect_ipv4():
    header = _sample_header(TRACETREE_EVENT_CONNECT)
    payload = {
        "sockfd": 3,
        "retval": 0,
        "family": 2,  # AF_INET
        "port": 443,
        "addr_class": TRACETREE_ADDR_PUBLIC,
        "addr_bytes": socket.inet_pton(socket.AF_INET, "93.184.216.34") + b"\x00" * 12,
    }
    raw = encode_event(TRACETREE_EVENT_CONNECT, header, payload)
    assert len(raw) == 232

    decoded = decode_event(raw)
    assert decoded["event_type"] == TRACETREE_EVENT_CONNECT
    assert decoded["port"] == 443
    assert decoded["destination"] == "93.184.216.34:443"
    assert decoded["addr_class"] == TRACETREE_ADDR_PUBLIC


def test_roundtrip_connect_ipv6():
    header = _sample_header(TRACETREE_EVENT_CONNECT)
    payload = {
        "sockfd": 5,
        "retval": 0,
        "family": 10,  # AF_INET6
        "port": 8080,
        "addr_class": TRACETREE_ADDR_LOOPBACK,
        "addr_bytes": socket.inet_pton(socket.AF_INET6, "::1"),
    }
    raw = encode_event(TRACETREE_EVENT_CONNECT, header, payload)
    assert len(raw) == 232

    decoded = decode_event(raw)
    assert decoded["event_type"] == TRACETREE_EVENT_CONNECT
    assert decoded["port"] == 8080
    assert decoded["destination"] == "[::1]:8080"


def test_roundtrip_connect_unix():
    header = _sample_header(TRACETREE_EVENT_CONNECT)
    payload = {
        "sockfd": 6,
        "retval": 0,
        "family": 1,  # AF_UNIX
        "port": 0,
        "addr_class": TRACETREE_ADDR_UNIX,
        "unix_path": "/var/run/docker.sock",
    }
    raw = encode_event(TRACETREE_EVENT_CONNECT, header, payload)
    assert len(raw) == 232

    decoded = decode_event(raw)
    assert decoded["destination"] == "/var/run/docker.sock"
    assert decoded["unix_path"] == "/var/run/docker.sock"


def test_roundtrip_fork():
    header = _sample_header(TRACETREE_EVENT_FORK)
    payload = {
        "child_tgid": 2002,
        "child_tid": 2002,
        "child_start_time_ns": 1_700_000_000_500_000,
        "clone_flags": 0x1200011,
    }
    raw = encode_event(TRACETREE_EVENT_FORK, header, payload)
    assert len(raw) == 104

    decoded = decode_event(raw)
    assert decoded["child_tgid"] == 2002
    assert decoded["child_tid"] == 2002
    assert decoded["clone_flags"] == 0x1200011


def test_roundtrip_ptrace():
    header = _sample_header(TRACETREE_EVENT_PTRACE)
    payload = {
        "request": 16,  # PTRACE_ATTACH
        "target_pid": 3003,
        "addr": 0,
        "data": 0,
        "retval": 0,
    }
    raw = encode_event(TRACETREE_EVENT_PTRACE, header, payload)
    assert len(raw) == 120

    decoded = decode_event(raw)
    assert decoded["request"] == 16
    assert decoded["target_pid"] == 3003


def test_roundtrip_exit():
    header = _sample_header(TRACETREE_EVENT_EXIT)
    payload = {
        "exit_code": 137,
        "signal": 9,
        "is_group_exit": True,
    }
    raw = encode_event(TRACETREE_EVENT_EXIT, header, payload)
    assert len(raw) == 96

    decoded = decode_event(raw)
    assert decoded["exit_code"] == 137
    assert decoded["signal"] == 9
    assert decoded["is_group_exit"] is True


def test_roundtrip_lost():
    header = _sample_header(TRACETREE_EVENT_LOST)
    payload = {
        "lost_count": 150,
        "window_start_ns": 1_000_000,
        "window_end_ns": 2_000_000,
        "reason_code": TRACETREE_LOST_RESERVE_FAIL,
    }
    raw = encode_event(TRACETREE_EVENT_LOST, header, payload)
    assert len(raw) == 112

    decoded = decode_event(raw)
    assert decoded["lost_count"] == 150
    assert decoded["reason_code"] == TRACETREE_LOST_RESERVE_FAIL


# --------------------------------------------------------------------------- #
#  Test 3: Reject Bad Data (Version, Size, Truncation, Unknown Type)
# --------------------------------------------------------------------------- #

def test_reject_short_buffer():
    with pytest.raises(EbpfDecodeError, match="Buffer too short"):
        decode_event(b"\x01\x00\x00")


def test_reject_wrong_version():
    header = _sample_header(TRACETREE_EVENT_EXIT)
    header["version"] = 2  # Not version 1
    raw = encode_event(TRACETREE_EVENT_EXIT, header, {"exit_code": 0})
    with pytest.raises(EbpfDecodeError, match="Contract version mismatch: got version 2"):
        decode_event(raw)


def test_reject_buffer_size_mismatch():
    header = _sample_header(TRACETREE_EVENT_EXIT)
    raw = bytearray(encode_event(TRACETREE_EVENT_EXIT, header, {"exit_code": 0}))
    # Corrupt header size field (offset 6)
    raw[6] = 200
    with pytest.raises(EbpfDecodeError, match="Buffer size mismatch"):
        decode_event(bytes(raw))


def test_reject_unknown_event_type():
    header = _sample_header(TRACETREE_EVENT_EXIT)
    raw = bytearray(encode_event(TRACETREE_EVENT_EXIT, header, {"exit_code": 0}))
    # Corrupt event_type field (offset 4) to 99
    raw[4] = 99
    with pytest.raises(EbpfDecodeError, match="Unknown event type: 99"):
        decode_event(bytes(raw))


def test_handle_truncated_flag():
    header = _sample_header(TRACETREE_EVENT_EXEC)
    header["flags"] = TRACETREE_FLAG_TRUNCATED
    raw = encode_event(TRACETREE_EVENT_EXEC, header, {"filename": "/bin/sh"})
    decoded = decode_event(raw)
    assert decoded["is_truncated"] is True
    assert decoded["flags"] & TRACETREE_FLAG_TRUNCATED


# --------------------------------------------------------------------------- #
#  Test 4: map_ebpf_to_parsed_data Contract Parity
# --------------------------------------------------------------------------- #

def test_map_ebpf_to_parsed_data_schema():
    """Verify that mapped output has all keys expected from monitor.parser."""
    h_exec = _sample_header(TRACETREE_EVENT_EXEC)
    h_fork = _sample_header(TRACETREE_EVENT_FORK)
    h_open = _sample_header(TRACETREE_EVENT_OPENAT)
    h_open["tgid"] = 2002  # Child process opens file
    h_conn = _sample_header(TRACETREE_EVENT_CONNECT)
    h_conn["tgid"] = 2002
    h_ptrace = _sample_header(TRACETREE_EVENT_PTRACE)
    h_lost = _sample_header(TRACETREE_EVENT_LOST)

    events_raw = [
        encode_event(TRACETREE_EVENT_EXEC, h_exec, {"filename": "/usr/bin/python3", "argv": "app.py"}),
        encode_event(TRACETREE_EVENT_FORK, h_fork, {"child_tgid": 2002, "child_tid": 2002}),
        encode_event(TRACETREE_EVENT_OPENAT, h_open, {"path": "/etc/shadow"}),
        encode_event(TRACETREE_EVENT_CONNECT, h_conn, {
            "family": 2,
            "port": 4444,  # Suspicious port
            "addr_class": TRACETREE_ADDR_PUBLIC,
            "addr_bytes": socket.inet_pton(socket.AF_INET, "1.2.3.4") + b"\x00" * 12,
        }),
        encode_event(TRACETREE_EVENT_PTRACE, h_ptrace, {"target_pid": 1, "request": 16}),
        encode_event(TRACETREE_EVENT_LOST, h_lost, {"lost_count": 5, "reason_code": 1}),
    ]

    parsed = map_ebpf_to_parsed_data(events_raw)

    # Core required keys
    assert "processes" in parsed
    assert "parent_map" in parsed
    assert "events" in parsed
    assert "flags" in parsed
    assert "network_destinations" in parsed
    assert "total_severity_score" in parsed
    assert "has_timestamps" in parsed
    assert "event_count" in parsed

    # Check process tracking
    assert "1001" in parsed["processes"]
    assert "2002" in parsed["processes"]
    assert parsed["parent_map"]["2002"] == "1001"
    assert "2002" in parsed["processes"]["1001"]["children"]
    assert "/etc/shadow" in parsed["processes"]["2002"]["files"]
    assert "1.2.3.4:4444" in parsed["processes"]["2002"]["network"]
    assert "1.2.3.4:4444" in parsed["network_destinations"]

    # Check flags raised
    flags_text = " ".join(parsed["flags"])
    assert "/etc/shadow" in flags_text
    assert "4444" in flags_text
    assert "ptrace" in flags_text
    assert "Telemetry loss" in flags_text

    # Check total severity score accumulated
    assert parsed["total_severity_score"] > 20.0


# --------------------------------------------------------------------------- #
#  Test 5: Compatibility with graph.builder.build_cascade_graph
# --------------------------------------------------------------------------- #

def test_feed_into_cascade_graph():
    """Verify that feeding mapped eBPF events into build_cascade_graph produces a valid DAG."""
    h_exec = _sample_header(TRACETREE_EVENT_EXEC)
    h_fork = _sample_header(TRACETREE_EVENT_FORK)
    h_open = _sample_header(TRACETREE_EVENT_OPENAT)
    h_open["tgid"] = 2002
    h_conn = _sample_header(TRACETREE_EVENT_CONNECT)
    h_conn["tgid"] = 2002

    events_raw = [
        encode_event(TRACETREE_EVENT_EXEC, h_exec, {"filename": "/usr/bin/python3"}),
        encode_event(TRACETREE_EVENT_FORK, h_fork, {"child_tgid": 2002, "child_tid": 2002}),
        encode_event(TRACETREE_EVENT_OPENAT, h_open, {"path": "/etc/passwd"}),
        encode_event(TRACETREE_EVENT_CONNECT, h_conn, {
            "family": 2,
            "port": 80,
            "addr_class": TRACETREE_ADDR_PUBLIC,
            "addr_bytes": socket.inet_pton(socket.AF_INET, "93.184.216.34") + b"\x00" * 12,
        }),
    ]

    parsed = map_ebpf_to_parsed_data(events_raw)

    # Invoke downstream cascade graph builder
    graph_dict = build_cascade_graph(parsed)

    assert "nodes" in graph_dict
    assert "edges" in graph_dict
    assert "stats" in graph_dict
    assert "raw_graph" in graph_dict

    node_ids = {n["data"]["id"] for n in graph_dict["nodes"]}
    assert "1001" in node_ids
    assert "2002" in node_ids
    assert "file_/etc/passwd" in node_ids
    assert "net_93.184.216.34:80" in node_ids


def test_map_mixed_input_types():
    """Verify map_ebpf_to_parsed_data accepts mixed raw bytes and pre-decoded dicts."""
    h_exec = _sample_header(TRACETREE_EVENT_EXEC)
    h_open = _sample_header(TRACETREE_EVENT_OPENAT)

    raw_exec = encode_event(TRACETREE_EVENT_EXEC, h_exec, {"filename": "/bin/ls"})
    decoded_open = decode_event(encode_event(TRACETREE_EVENT_OPENAT, h_open, {"path": "/tmp/test.txt"}))

    parsed = map_ebpf_to_parsed_data([raw_exec, decoded_open])
    assert parsed["event_count"] == 2
    assert "processes" in parsed


def test_map_invalid_input_type():
    with pytest.raises(TypeError, match="Expected bytes or dict event"):
        map_ebpf_to_parsed_data([12345])  # type: ignore


# --------------------------------------------------------------------------- #
#  Test 6: Dynamic C vs Python Layout Parity (Clang Compiler Verification)
# --------------------------------------------------------------------------- #

def test_c_compiler_layout_parity(tmp_path):
    """
    Compile a C binary against ebpf/events.h using clang and dynamically verify
    that every struct's sizeof and every field's offsetof matches ctypes in monitor.ebpf_schema.
    Fails immediately if Python layout diverges from C.
    """
    clang_path = shutil.which("clang") or shutil.which("gcc")
    if not clang_path:
        pytest.skip("Neither clang nor gcc found to verify C struct layout")

    c_program = """
#include <stdio.h>
#include <stddef.h>
#include "ebpf/events.h"

int main() {
#define DUMP_STRUCT(c_type, py_name) \\
    printf("STRUCT %s %zu\\n", py_name, sizeof(c_type))

#define DUMP_FIELD(c_type, field, py_name) \\
    printf("FIELD %s %s %zu\\n", py_name, #field, offsetof(c_type, field))

    DUMP_STRUCT(struct tracetree_event_header, "EventHeader");
    DUMP_FIELD(struct tracetree_event_header, version, "EventHeader");
    DUMP_FIELD(struct tracetree_event_header, event_type, "EventHeader");
    DUMP_FIELD(struct tracetree_event_header, size, "EventHeader");
    DUMP_FIELD(struct tracetree_event_header, flags, "EventHeader");
    DUMP_FIELD(struct tracetree_event_header, cpu, "EventHeader");
    DUMP_FIELD(struct tracetree_event_header, ts_ns, "EventHeader");
    DUMP_FIELD(struct tracetree_event_header, start_time_ns, "EventHeader");
    DUMP_FIELD(struct tracetree_event_header, cgroup_id, "EventHeader");
    DUMP_FIELD(struct tracetree_event_header, scope_id, "EventHeader");
    DUMP_FIELD(struct tracetree_event_header, tgid, "EventHeader");
    DUMP_FIELD(struct tracetree_event_header, tid, "EventHeader");
    DUMP_FIELD(struct tracetree_event_header, ppid, "EventHeader");
    DUMP_FIELD(struct tracetree_event_header, uid, "EventHeader");
    DUMP_FIELD(struct tracetree_event_header, comm, "EventHeader");

    DUMP_STRUCT(struct tracetree_event_exec, "EventExec");
    DUMP_FIELD(struct tracetree_event_exec, retval, "EventExec");
    DUMP_FIELD(struct tracetree_event_exec, filename_len, "EventExec");
    DUMP_FIELD(struct tracetree_event_exec, argv_len, "EventExec");
    DUMP_FIELD(struct tracetree_event_exec, filename, "EventExec");
    DUMP_FIELD(struct tracetree_event_exec, argv, "EventExec");

    DUMP_STRUCT(struct tracetree_event_openat, "EventOpenat");
    DUMP_FIELD(struct tracetree_event_openat, dfd, "EventOpenat");
    DUMP_FIELD(struct tracetree_event_openat, flags, "EventOpenat");
    DUMP_FIELD(struct tracetree_event_openat, mode, "EventOpenat");
    DUMP_FIELD(struct tracetree_event_openat, retval, "EventOpenat");
    DUMP_FIELD(struct tracetree_event_openat, path_len, "EventOpenat");
    DUMP_FIELD(struct tracetree_event_openat, path, "EventOpenat");

    DUMP_STRUCT(struct tracetree_event_connect, "EventConnect");
    DUMP_FIELD(struct tracetree_event_connect, sockfd, "EventConnect");
    DUMP_FIELD(struct tracetree_event_connect, retval, "EventConnect");
    DUMP_FIELD(struct tracetree_event_connect, family, "EventConnect");
    DUMP_FIELD(struct tracetree_event_connect, port, "EventConnect");
    DUMP_FIELD(struct tracetree_event_connect, addr_class, "EventConnect");
    DUMP_FIELD(struct tracetree_event_connect, addr, "EventConnect");
    DUMP_FIELD(struct tracetree_event_connect, unix_path_len, "EventConnect");
    DUMP_FIELD(struct tracetree_event_connect, unix_path, "EventConnect");

    DUMP_STRUCT(struct tracetree_event_fork, "EventFork");
    DUMP_FIELD(struct tracetree_event_fork, child_tgid, "EventFork");
    DUMP_FIELD(struct tracetree_event_fork, child_tid, "EventFork");
    DUMP_FIELD(struct tracetree_event_fork, child_start_time_ns, "EventFork");
    DUMP_FIELD(struct tracetree_event_fork, clone_flags, "EventFork");

    DUMP_STRUCT(struct tracetree_event_ptrace, "EventPtrace");
    DUMP_FIELD(struct tracetree_event_ptrace, request, "EventPtrace");
    DUMP_FIELD(struct tracetree_event_ptrace, target_pid, "EventPtrace");
    DUMP_FIELD(struct tracetree_event_ptrace, addr, "EventPtrace");
    DUMP_FIELD(struct tracetree_event_ptrace, data, "EventPtrace");
    DUMP_FIELD(struct tracetree_event_ptrace, retval, "EventPtrace");

    DUMP_STRUCT(struct tracetree_event_exit, "EventExit");
    DUMP_FIELD(struct tracetree_event_exit, exit_code, "EventExit");
    DUMP_FIELD(struct tracetree_event_exit, signal, "EventExit");
    DUMP_FIELD(struct tracetree_event_exit, is_group_exit, "EventExit");

    DUMP_STRUCT(struct tracetree_event_lost, "EventLost");
    DUMP_FIELD(struct tracetree_event_lost, lost_count, "EventLost");
    DUMP_FIELD(struct tracetree_event_lost, window_start_ns, "EventLost");
    DUMP_FIELD(struct tracetree_event_lost, window_end_ns, "EventLost");
    DUMP_FIELD(struct tracetree_event_lost, reason_code, "EventLost");

    return 0;
}
"""
    c_src = tmp_path / "check_layout.c"
    bin_file = tmp_path / "check_layout"
    c_src.write_text(c_program)

    compile_cmd = [clang_path, "-O2", "-I.", str(c_src), "-o", str(bin_file)]
    res = subprocess.run(compile_cmd, capture_output=True, text=True)
    assert res.returncode == 0, f"Clang compilation failed: {res.stderr}"

    run_res = subprocess.run([str(bin_file)], capture_output=True, text=True)
    assert run_res.returncode == 0, f"Binary execution failed: {run_res.stderr}"

    py_struct_map = {
        "EventHeader": EventHeader,
        "EventExec": EventExec,
        "EventOpenat": EventOpenat,
        "EventConnect": EventConnect,
        "EventFork": EventFork,
        "EventPtrace": EventPtrace,
        "EventExit": EventExit,
        "EventLost": EventLost,
    }

    for line in run_res.stdout.strip().splitlines():
        parts = line.split()
        if parts[0] == "STRUCT":
            py_name, c_size = parts[1], int(parts[2])
            py_cls = py_struct_map[py_name]
            py_size = ctypes.sizeof(py_cls)
            assert py_size == c_size, f"Size mismatch for {py_name}: Python={py_size}, C={c_size}"
        elif parts[0] == "FIELD":
            py_name, field_name, c_offset = parts[1], parts[2], int(parts[3])
            py_cls = py_struct_map[py_name]
            field_obj = getattr(py_cls, field_name)
            py_offset = field_obj.offset
            assert py_offset == c_offset, (
                f"Offset mismatch for {py_name}.{field_name}: Python={py_offset}, C={c_offset}"
            )


# --------------------------------------------------------------------------- #
#  Test 7: PID Reuse Disambiguation
# --------------------------------------------------------------------------- #

def test_pid_reuse_distinct_nodes():
    """
    Verify that when a PID is recycled (tgid 1001 at start_time_ns A, then
    tgid 1001 at start_time_ns B), the mapper emits two distinct process keys
    and build_cascade_graph creates two distinct process nodes.
    """
    h_base = {
        "version": TRACETREE_EVENT_VERSION,
        "flags": 0,
        "cpu": 0,
        "cgroup_id": 100,
        "scope_id": 0,
        "tgid": 1001,
        "tid": 1001,
        "ppid": 1,
        "uid": 1000,
    }

    # Incarnation A: curl running at birth time 1_000_000
    h_exec_A = dict(h_base, ts_ns=1_000_000, start_time_ns=1_000_000, comm="curl")
    h_exit_A = dict(h_base, ts_ns=1_005_000, start_time_ns=1_000_000, comm="curl")

    # Incarnation B: python3 reusing PID 1001 at birth time 2_000_000
    h_exec_B = dict(h_base, ts_ns=2_000_000, start_time_ns=2_000_000, comm="python3")

    events = [
        encode_event(TRACETREE_EVENT_EXEC, h_exec_A, {"filename": "/bin/curl", "argv": "curl"}),
        encode_event(TRACETREE_EVENT_EXIT, h_exit_A, {"exit_code": 0}),
        encode_event(TRACETREE_EVENT_EXEC, h_exec_B, {"filename": "/usr/bin/python3", "argv": "python3"}),
    ]

    parsed = map_ebpf_to_parsed_data(events)
    graph = build_cascade_graph(parsed)

    # 1. Parsed data processes must have two distinct keys
    assert "1001" in parsed["processes"], "First incarnation must retain bare PID"
    reused_key = "1001#2000000"
    assert reused_key in parsed["processes"], "Second incarnation must have disambiguated key"
    assert parsed["processes"]["1001"]["command"] == "curl"
    assert parsed["processes"][reused_key]["command"] == "python3"

    # 2. Graph must contain two distinct process nodes
    proc_nodes = {n["data"]["id"]: n["data"]["label"] for n in graph["nodes"] if n["data"]["type"] == "process"}
    assert "1001" in proc_nodes
    assert reused_key in proc_nodes
    assert proc_nodes["1001"] == "curl"
    assert proc_nodes[reused_key] == "python3"


# --------------------------------------------------------------------------- #
#  Test 8: LOST Telemetry Visible in Flags & Graph
# --------------------------------------------------------------------------- #

def test_lost_visible_in_graph():
    """
    Verify that LOST events between normal events are not silently dropped:
    they must produce an entry in parsed_data["flags"] and a gap marker node in the graph.
    """
    h_base = {
        "version": TRACETREE_EVENT_VERSION,
        "flags": 0,
        "cpu": 0,
        "cgroup_id": 100,
        "scope_id": 0,
        "tgid": 1001,
        "tid": 1001,
        "ppid": 1,
        "uid": 1000,
        "comm": "python3",
    }

    events = [
        encode_event(TRACETREE_EVENT_EXEC, dict(h_base, ts_ns=1_000_000, start_time_ns=1_000_000), {
            "filename": "/usr/bin/python3", "argv": "python3", "retval": 0
        }),
        encode_event(TRACETREE_EVENT_LOST, dict(h_base, ts_ns=2_000_000, start_time_ns=1_000_000), {
            "lost_count": 42, "window_start_ns": 1_100_000, "window_end_ns": 1_900_000, "reason_code": TRACETREE_LOST_RESERVE_FAIL
        }),
        encode_event(TRACETREE_EVENT_EXIT, dict(h_base, ts_ns=3_000_000, start_time_ns=1_000_000), {
            "exit_code": 0, "signal": 0, "is_group_exit": True
        }),
    ]

    parsed = map_ebpf_to_parsed_data(events)
    graph = build_cascade_graph(parsed)

    # 1. Entry in parsed_data["flags"]
    assert any("Telemetry loss detected: 42 events dropped" in f for f in parsed["flags"])

    # 2. Gap marker node in the graph
    gap_nodes = [n for n in graph["nodes"] if "gap" in n["data"]["id"] or "GAP" in n["data"]["label"]]
    assert len(gap_nodes) >= 1, "Expected at least one gap marker node in graph"
    assert "42 events lost" in gap_nodes[0]["data"]["label"]
    assert gap_nodes[0]["data"]["type"] == "gap"

    # 3. Gap marker edge connecting to the parent process
    gap_edges = [e for e in graph["edges"] if e["data"]["target"] == gap_nodes[0]["data"]["id"]]
    assert len(gap_edges) >= 1, "Expected an edge connecting process to the gap marker"
    assert gap_edges[0]["data"]["source"] == "1001"
    assert gap_edges[0]["data"]["label"] == "telemetry_gap"


# --------------------------------------------------------------------------- #
#  Test 9: addr_class Carried to parsed_data and Graph
# --------------------------------------------------------------------------- #

def test_addr_class_carried():
    """
    Verify connect events to 127.0.0.1, 10.0.0.5, and 93.184.216.34 carry
    addr_class to both parsed_data and destination_category in the graph.
    """
    h_base = {
        "version": TRACETREE_EVENT_VERSION,
        "flags": 0,
        "cpu": 0,
        "cgroup_id": 100,
        "scope_id": 0,
        "tgid": 1001,
        "tid": 1001,
        "ppid": 1,
        "uid": 1000,
        "comm": "python3",
    }

    events = [
        encode_event(TRACETREE_EVENT_CONNECT, dict(h_base, ts_ns=1_000_000, start_time_ns=1_000_000), {
            "family": 2, "port": 80, "addr_class": TRACETREE_ADDR_LOOPBACK,
            "addr_bytes": socket.inet_pton(socket.AF_INET, "127.0.0.1") + b"\x00" * 12,
        }),
        encode_event(TRACETREE_EVENT_CONNECT, dict(h_base, ts_ns=2_000_000, start_time_ns=1_000_000), {
            "family": 2, "port": 80, "addr_class": TRACETREE_ADDR_PRIVATE,
            "addr_bytes": socket.inet_pton(socket.AF_INET, "10.0.0.5") + b"\x00" * 12,
        }),
        encode_event(TRACETREE_EVENT_CONNECT, dict(h_base, ts_ns=3_000_000, start_time_ns=1_000_000), {
            "family": 2, "port": 443, "addr_class": TRACETREE_ADDR_PUBLIC,
            "addr_bytes": socket.inet_pton(socket.AF_INET, "93.184.216.34") + b"\x00" * 12,
        }),
    ]

    parsed = map_ebpf_to_parsed_data(events)
    graph = build_cascade_graph(parsed)

    # 1. addr_class is carried in parsed_data["events"] (top-level and in details)
    conn_events = [e for e in parsed["events"] if e["type"] == "connect"]
    assert len(conn_events) == 3

    assert conn_events[0]["addr_class"] == TRACETREE_ADDR_LOOPBACK
    assert conn_events[0]["addr_class_name"] == "loopback"
    assert conn_events[0]["details"]["category"] == "loopback"

    assert conn_events[1]["addr_class"] == TRACETREE_ADDR_PRIVATE
    assert conn_events[1]["addr_class_name"] == "private"
    assert conn_events[1]["details"]["category"] == "private"

    assert conn_events[2]["addr_class"] == TRACETREE_ADDR_PUBLIC
    assert conn_events[2]["addr_class_name"] == "public"
    assert conn_events[2]["details"]["category"] == "public"

    # 2. destination_category is carried to the graph nodes
    raw_nodes = dict(graph["raw_graph"].nodes(data=True))
    assert raw_nodes["net_127.0.0.1:80"]["destination_category"] == "loopback"
    assert raw_nodes["net_10.0.0.5:80"]["destination_category"] == "private"
    assert raw_nodes["net_93.184.216.34:443"]["destination_category"] == "public"


# --------------------------------------------------------------------------- #
#  Test 10: Complete Lifecycle PID Reuse with Sub-process Lineage
# --------------------------------------------------------------------------- #

def test_pid_reuse_full_lifecycle():
    """
    Verify complete PID reuse lifecycle:
    Incarnation A (tgid 1001, start A): exec, openat, connect, exit.
    Incarnation B (tgid 1001, start B): exec, openat, connect, fork child 2002.
    Assert B's openat and connect attach to the B key (1001#start_B), not bare 1001.
    Assert child 2002's parent edge points to B (1001#start_B), not A (1001).
    """
    h_base = {
        "version": TRACETREE_EVENT_VERSION,
        "flags": 0,
        "cpu": 0,
        "cgroup_id": 100,
        "scope_id": 0,
        "tid": 1001,
        "ppid": 1,
        "uid": 1000,
    }

    # Incarnation A: start_time_ns = 1_000_000
    h_A = dict(h_base, tgid=1001, start_time_ns=1_000_000, comm="curl")
    ev_A_exec = encode_event(TRACETREE_EVENT_EXEC, dict(h_A, ts_ns=1_000_000), {"filename": "/bin/curl", "argv": "curl"})
    ev_A_open = encode_event(TRACETREE_EVENT_OPENAT, dict(h_A, ts_ns=1_001_000), {"path": "/etc/hosts"})
    ev_A_conn = encode_event(TRACETREE_EVENT_CONNECT, dict(h_A, ts_ns=1_002_000), {
        "family": 2, "port": 80, "addr_class": TRACETREE_ADDR_PUBLIC,
        "addr_bytes": socket.inet_pton(socket.AF_INET, "1.1.1.1") + b"\x00" * 12,
    })
    ev_A_exit = encode_event(TRACETREE_EVENT_EXIT, dict(h_A, ts_ns=1_005_000), {"exit_code": 0})

    # Incarnation B: PID 1001 reused at start_time_ns = 2_000_000
    h_B = dict(h_base, tgid=1001, start_time_ns=2_000_000, comm="python3")
    ev_B_exec = encode_event(TRACETREE_EVENT_EXEC, dict(h_B, ts_ns=2_000_000), {"filename": "/usr/bin/python3", "argv": "python3"})
    ev_B_open = encode_event(TRACETREE_EVENT_OPENAT, dict(h_B, ts_ns=2_001_000), {"path": "/etc/shadow"})
    ev_B_conn = encode_event(TRACETREE_EVENT_CONNECT, dict(h_B, ts_ns=2_002_000), {
        "family": 2, "port": 443, "addr_class": TRACETREE_ADDR_PUBLIC,
        "addr_bytes": socket.inet_pton(socket.AF_INET, "2.2.2.2") + b"\x00" * 12,
    })
    ev_B_fork = encode_event(TRACETREE_EVENT_FORK, dict(h_B, ts_ns=2_003_000), {
        "child_tgid": 2002, "child_tid": 2002, "child_start_time_ns": 2_003_000,
    })

    # Child 2002
    h_C = dict(h_base, tgid=2002, tid=2002, ppid=1001, start_time_ns=2_003_000, comm="sh")
    ev_C_exec = encode_event(TRACETREE_EVENT_EXEC, dict(h_C, ts_ns=2_004_000), {"filename": "/bin/sh", "argv": "sh"})

    events = [ev_A_exec, ev_A_open, ev_A_conn, ev_A_exit, ev_B_exec, ev_B_open, ev_B_conn, ev_B_fork, ev_C_exec]
    parsed = map_ebpf_to_parsed_data(events)
    graph = build_cascade_graph(parsed)

    key_A = "1001"
    key_B = "1001#2000000"
    child_key = "2002"

    # Verify A has only A's resources
    assert "/etc/hosts" in parsed["processes"][key_A]["files"]
    assert "1.1.1.1:80" in parsed["processes"][key_A]["network"]
    assert "/etc/shadow" not in parsed["processes"][key_A]["files"]
    assert "2.2.2.2:443" not in parsed["processes"][key_A]["network"]

    # Verify B's openat and connect attach to key_B, not key_A
    assert "/etc/shadow" in parsed["processes"][key_B]["files"]
    assert "2.2.2.2:443" in parsed["processes"][key_B]["network"]
    assert "/etc/hosts" not in parsed["processes"][key_B]["files"]
    assert "1.1.1.1:80" not in parsed["processes"][key_B]["network"]

    # Verify child 2002's parent edge points to B, not A
    assert parsed["parent_map"][child_key] == key_B
    clone_edges = [
        e["data"] for e in graph["edges"]
        if e["data"]["label"] == "clone" and e["data"]["target"] == child_key
    ]
    assert len(clone_edges) == 1
    assert clone_edges[0]["source"] == key_B, f"Expected parent {key_B}, got {clone_edges[0]['source']}"


# --------------------------------------------------------------------------- #
#  Test 11: Gap Marker Type and Edge Isolation
# --------------------------------------------------------------------------- #

def test_gap_not_counted_as_process():
    """
    Verify that a LOST telemetry gap marker node has type 'gap' and edge label 'telemetry_gap',
    and does NOT increment the process node count or clone edge count.
    """
    h_base = {
        "version": TRACETREE_EVENT_VERSION,
        "flags": 0,
        "cpu": 0,
        "cgroup_id": 100,
        "scope_id": 0,
        "tgid": 1001,
        "tid": 1001,
        "ppid": 1,
        "uid": 1000,
        "comm": "python3",
    }

    # Baseline: 1 process, 1 fork (1 child process, 1 clone edge)
    events_baseline = [
        encode_event(TRACETREE_EVENT_EXEC, dict(h_base, ts_ns=1_000_000, start_time_ns=1_000_000), {
            "filename": "/usr/bin/python3", "argv": "python3", "retval": 0
        }),
        encode_event(TRACETREE_EVENT_FORK, dict(h_base, ts_ns=1_001_000, start_time_ns=1_000_000), {
            "child_tgid": 2002, "child_tid": 2002, "child_start_time_ns": 1_001_000
        }),
    ]
    parsed_base = map_ebpf_to_parsed_data(events_baseline)
    graph_base = build_cascade_graph(parsed_base)

    base_process_count = sum(1 for n in graph_base["nodes"] if n["data"]["type"] == "process")
    base_clone_count = sum(1 for e in graph_base["edges"] if e["data"]["label"] == "clone")

    # With LOST event added
    events_with_gap = [
        encode_event(TRACETREE_EVENT_EXEC, dict(h_base, ts_ns=1_000_000, start_time_ns=1_000_000), {
            "filename": "/usr/bin/python3", "argv": "python3", "retval": 0
        }),
        encode_event(TRACETREE_EVENT_LOST, dict(h_base, ts_ns=1_000_500, start_time_ns=1_000_000), {
            "lost_count": 100, "window_start_ns": 1_000_100, "window_end_ns": 1_000_400, "reason_code": TRACETREE_LOST_RESERVE_FAIL
        }),
        encode_event(TRACETREE_EVENT_FORK, dict(h_base, ts_ns=1_001_000, start_time_ns=1_000_000), {
            "child_tgid": 2002, "child_tid": 2002, "child_start_time_ns": 1_001_000
        }),
    ]
    parsed_gap = map_ebpf_to_parsed_data(events_with_gap)
    graph_gap = build_cascade_graph(parsed_gap)

    gap_nodes = [n for n in graph_gap["nodes"] if n["data"]["type"] == "gap"]
    assert len(gap_nodes) == 1, "Expected exactly 1 node with type='gap'"

    gap_edges = [e for e in graph_gap["edges"] if e["data"]["label"] == "telemetry_gap"]
    assert len(gap_edges) == 1, "Expected exactly 1 edge with label='telemetry_gap'"

    gap_process_count = sum(1 for n in graph_gap["nodes"] if n["data"]["type"] == "process")
    gap_clone_count = sum(1 for e in graph_gap["edges"] if e["data"]["label"] == "clone")

    # Critical assertion: process and clone counts must NOT increase due to gap marker
    assert gap_process_count == base_process_count, (
        f"Gap altered process count: base={base_process_count}, with_gap={gap_process_count}"
    )
    assert gap_clone_count == base_clone_count, (
        f"Gap altered clone edge count: base={base_clone_count}, with_gap={gap_clone_count}"
    )


# --------------------------------------------------------------------------- #
#  Test 12: Cloud Metadata IP (169.254.169.254) Detection & Flagging
# --------------------------------------------------------------------------- #

def test_metadata_ip_flagged():
    """
    Verify connect to 169.254.169.254 (cloud metadata) is flagged with high severity (10.0),
    marked is_cloud_metadata=True, and categorized as 'cloud_metadata' in the graph.
    """
    h_base = {
        "version": TRACETREE_EVENT_VERSION,
        "flags": 0,
        "cpu": 0,
        "cgroup_id": 100,
        "scope_id": 0,
        "tgid": 1001,
        "tid": 1001,
        "ppid": 1,
        "uid": 1000,
        "comm": "python3",
    }

    # IPv4 connect to 169.254.169.254:80
    events = [
        encode_event(TRACETREE_EVENT_CONNECT, dict(h_base, ts_ns=1_000_000, start_time_ns=1_000_000), {
            "family": 2, "port": 80, "addr_class": TRACETREE_ADDR_PRIVATE,
            "addr_bytes": socket.inet_pton(socket.AF_INET, "169.254.169.254") + b"\x00" * 12,
        }),
    ]

    parsed = map_ebpf_to_parsed_data(events)
    graph = build_cascade_graph(parsed)

    event = parsed["events"][0]
    assert event["severity"] == 10.0
    assert event["is_cloud_metadata"] is True
    assert event["details"]["category"] == "cloud_metadata"

    assert any("Cloud metadata service access detected" in f for f in parsed["flags"])
    assert parsed["total_severity_score"] >= 10.0

    raw_nodes = dict(graph["raw_graph"].nodes(data=True))
    node_data = raw_nodes["net_169.254.169.254:80"]
    assert node_data["destination_category"] == "cloud_metadata"
    assert node_data["severity"] == 10.0

