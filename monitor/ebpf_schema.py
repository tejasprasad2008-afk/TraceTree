"""
SPDX-License-Identifier: Apache-2.0
Copyright (C) 2026 TraceTree Authors

eBPF Event Schema & Decoder for TraceTree.
Directly mirrors ebpf/events.h (Contract Version 1).
"""

import ctypes
import ipaddress
import socket
from typing import List, Dict, Any, Union, Optional, Set, Tuple
from monitor.utils import BENIGN_BINARIES, is_sensitive_path

# Contract Version
TRACETREE_EVENT_VERSION = 1

# Event Types
TRACETREE_EVENT_EXEC = 1
TRACETREE_EVENT_OPENAT = 2
TRACETREE_EVENT_CONNECT = 3
TRACETREE_EVENT_PTRACE = 4
TRACETREE_EVENT_EXIT = 5
TRACETREE_EVENT_FORK = 6
TRACETREE_EVENT_LOST = 7

# Header Flags
TRACETREE_FLAG_TRUNCATED = 1 << 0

# Network Address Classes
# TRACETREE_ADDR_LOOPBACK (1): 127.0.0.0/8, ::1/128, ::ffff:127.0.0.0/104
# TRACETREE_ADDR_PRIVATE (2): RFC1918 (10/8, 172.16/12, 192.168/16), 169.254/16, fc00::/7, fe80::/10, mapped equivalents
# TRACETREE_ADDR_PUBLIC (3): Globally routable unicast IPv4/IPv6, mapped public IPv4
# TRACETREE_ADDR_UNIX (4): AF_UNIX local filesystem or abstract domain sockets
# TRACETREE_ADDR_OTHER (5): Multicast, broadcast, unspecified (0.0.0.0, ::), netlink, packet, unknown
TRACETREE_ADDR_LOOPBACK = 1
TRACETREE_ADDR_PRIVATE = 2
TRACETREE_ADDR_PUBLIC = 3
TRACETREE_ADDR_UNIX = 4
TRACETREE_ADDR_OTHER = 5

# Lost Reason Codes
TRACETREE_LOST_RESERVE_FAIL = 1
TRACETREE_LOST_MEM_LIMIT = 2
TRACETREE_LOST_FILTER_DROP = 3

# Buffer Dimensions
TRACETREE_PATH_MAX = 256
TRACETREE_ARGV_MAX = 512
TRACETREE_UNIX_PATH_MAX = 108


class EbpfDecodeError(ValueError):
    """Raised when an eBPF event buffer fails validation or decoding."""
    pass


# --------------------------------------------------------------------------- #
#  ctypes Little-Endian Binary Layouts (Byte-for-byte match to ebpf/events.h)
# --------------------------------------------------------------------------- #

class EventHeader(ctypes.LittleEndianStructure):
    _fields_ = [
        ("version", ctypes.c_uint32),        # offset 0,  size 4
        ("event_type", ctypes.c_uint16),     # offset 4,  size 2
        ("size", ctypes.c_uint16),           # offset 6,  size 2
        ("flags", ctypes.c_uint32),          # offset 8,  size 4
        ("cpu", ctypes.c_uint32),            # offset 12, size 4
        ("ts_ns", ctypes.c_uint64),          # offset 16, size 8
        ("start_time_ns", ctypes.c_uint64),  # offset 24, size 8
        ("cgroup_id", ctypes.c_uint64),      # offset 32, size 8
        ("scope_id", ctypes.c_uint64),       # offset 40, size 8 (reserved and unused; no enforcement capability)
        ("tgid", ctypes.c_uint32),           # offset 48, size 4
        ("tid", ctypes.c_uint32),            # offset 52, size 4
        ("ppid", ctypes.c_uint32),           # offset 56, size 4
        ("uid", ctypes.c_uint32),            # offset 60, size 4
        ("comm", ctypes.c_char * 16),        # offset 64, size 16
    ]


class EventExec(ctypes.LittleEndianStructure):
    _fields_ = [
        ("header", EventHeader),                               # offset 0,   size 80
        ("retval", ctypes.c_int32),                            # offset 80,  size 4
        ("filename_len", ctypes.c_uint16),                     # offset 84,  size 2
        ("argv_len", ctypes.c_uint16),                         # offset 86,  size 2
        ("filename", ctypes.c_char * TRACETREE_PATH_MAX),      # offset 88,  size 256
        ("argv", ctypes.c_char * TRACETREE_ARGV_MAX),          # offset 344, size 512
    ]


class EventOpenat(ctypes.LittleEndianStructure):
    _fields_ = [
        ("header", EventHeader),                               # offset 0,   size 80
        ("dfd", ctypes.c_int32),                               # offset 80,  size 4
        ("flags", ctypes.c_uint32),                            # offset 84,  size 4
        ("mode", ctypes.c_uint32),                             # offset 88,  size 4
        ("retval", ctypes.c_int32),                            # offset 92,  size 4
        ("path_len", ctypes.c_uint16),                         # offset 96,  size 2
        ("_pad", ctypes.c_uint16),                             # offset 98,  size 2
        ("path", ctypes.c_char * TRACETREE_PATH_MAX),          # offset 100, size 256
        ("_pad2", ctypes.c_uint8 * 4),                         # offset 356, size 4
    ]


class EventConnect(ctypes.LittleEndianStructure):
    _fields_ = [
        ("header", EventHeader),                               # offset 0,   size 80
        ("sockfd", ctypes.c_int32),                            # offset 80,  size 4
        ("retval", ctypes.c_int32),                            # offset 84,  size 4
        ("family", ctypes.c_uint16),                           # offset 88,  size 2
        ("port", ctypes.c_uint16),                             # offset 90,  size 2
        ("addr_class", ctypes.c_uint8),                        # offset 92,  size 1
        ("_pad", ctypes.c_uint8 * 3),                          # offset 93,  size 3
        ("addr", ctypes.c_uint8 * 16),                         # offset 96,  size 16
        ("unix_path_len", ctypes.c_uint16),                    # offset 112, size 2
        ("_pad2", ctypes.c_uint8 * 6),                         # offset 114, size 6
        ("unix_path", ctypes.c_char * TRACETREE_UNIX_PATH_MAX),# offset 120, size 108
        ("_pad3", ctypes.c_uint8 * 4),                         # offset 228, size 4
    ]


class EventFork(ctypes.LittleEndianStructure):
    _fields_ = [
        ("header", EventHeader),                               # offset 0,  size 80
        ("child_tgid", ctypes.c_uint32),                       # offset 80, size 4
        ("child_tid", ctypes.c_uint32),                        # offset 84, size 4
        ("child_start_time_ns", ctypes.c_uint64),              # offset 88, size 8
        ("clone_flags", ctypes.c_uint64),                      # offset 96, size 8
    ]


class EventPtrace(ctypes.LittleEndianStructure):
    _fields_ = [
        ("header", EventHeader),                               # offset 0,   size 80
        ("request", ctypes.c_int64),                           # offset 80,  size 8
        ("target_pid", ctypes.c_int64),                        # offset 88,  size 8
        ("addr", ctypes.c_uint64),                             # offset 96,  size 8
        ("data", ctypes.c_uint64),                             # offset 104, size 8
        ("retval", ctypes.c_int64),                            # offset 112, size 8
    ]


class EventExit(ctypes.LittleEndianStructure):
    _fields_ = [
        ("header", EventHeader),                               # offset 0,  size 80
        ("exit_code", ctypes.c_int32),                         # offset 80, size 4
        ("signal", ctypes.c_uint32),                           # offset 84, size 4
        ("is_group_exit", ctypes.c_uint8),                     # offset 88, size 1
        ("_pad", ctypes.c_uint8 * 7),                          # offset 89, size 7
    ]


class EventLost(ctypes.LittleEndianStructure):
    # NOTE: lost_count in current captures may be inflated by a known
    # kernel-side double count that is being fixed, and must not be
    # used as an exact figure.
    _fields_ = [
        ("header", EventHeader),                               # offset 0,   size 80
        ("lost_count", ctypes.c_uint64),                       # offset 80,  size 8
        ("window_start_ns", ctypes.c_uint64),                  # offset 88,  size 8
        ("window_end_ns", ctypes.c_uint64),                    # offset 96,  size 8
        ("reason_code", ctypes.c_uint32),                      # offset 104, size 4
        ("_pad", ctypes.c_uint32),                             # offset 108, size 4
    ]


EVENT_TYPE_TO_STRUCT = {
    TRACETREE_EVENT_EXEC: EventExec,
    TRACETREE_EVENT_OPENAT: EventOpenat,
    TRACETREE_EVENT_CONNECT: EventConnect,
    TRACETREE_EVENT_PTRACE: EventPtrace,
    TRACETREE_EVENT_EXIT: EventExit,
    TRACETREE_EVENT_FORK: EventFork,
    TRACETREE_EVENT_LOST: EventLost,
}

EVENT_TYPE_NAMES = {
    TRACETREE_EVENT_EXEC: "execve",
    TRACETREE_EVENT_OPENAT: "openat",
    TRACETREE_EVENT_CONNECT: "connect",
    TRACETREE_EVENT_PTRACE: "ptrace",
    TRACETREE_EVENT_EXIT: "exit",
    TRACETREE_EVENT_FORK: "fork",
    TRACETREE_EVENT_LOST: "lost",
}

# Runtime assertions matching C _Static_assert
assert ctypes.sizeof(EventHeader) == 80, f"EventHeader size {ctypes.sizeof(EventHeader)} != 80"
assert ctypes.sizeof(EventExec) == 856, f"EventExec size {ctypes.sizeof(EventExec)} != 856"
assert ctypes.sizeof(EventOpenat) == 360, f"EventOpenat size {ctypes.sizeof(EventOpenat)} != 360"
assert ctypes.sizeof(EventConnect) == 232, f"EventConnect size {ctypes.sizeof(EventConnect)} != 232"
assert ctypes.sizeof(EventFork) == 104, f"EventFork size {ctypes.sizeof(EventFork)} != 104"
assert ctypes.sizeof(EventPtrace) == 120, f"EventPtrace size {ctypes.sizeof(EventPtrace)} != 120"
assert ctypes.sizeof(EventExit) == 96, f"EventExit size {ctypes.sizeof(EventExit)} != 96"
assert ctypes.sizeof(EventLost) == 112, f"EventLost size {ctypes.sizeof(EventLost)} != 112"


def _decode_string(raw_bytes: bytes, max_len: Optional[int] = None) -> str:
    """Safely decode null-terminated or bounded byte string."""
    if max_len is not None and max_len >= 0:
        raw_bytes = raw_bytes[:max_len]
    nul_idx = raw_bytes.find(b"\x00")
    if nul_idx != -1:
        raw_bytes = raw_bytes[:nul_idx]
    return raw_bytes.decode("utf-8", errors="replace")


def decode_event(data: bytes) -> Dict[str, Any]:
    """
    Decode raw binary bytes from eBPF ring buffer into a typed dictionary.

    Validates:
    - Buffer length >= EventHeader size
    - Contract version == TRACETREE_EVENT_VERSION (1)
    - Buffer length == header.size
    - Event type is registered
    - Struct size matches header.size

    Raises:
        EbpfDecodeError on any validation or format error.
    """
    header_size = ctypes.sizeof(EventHeader)
    if len(data) < header_size:
        raise EbpfDecodeError(
            f"Buffer too short for event header: got {len(data)} bytes, minimum is {header_size}"
        )

    header = EventHeader.from_buffer_copy(data[:header_size])

    if header.version != TRACETREE_EVENT_VERSION:
        raise EbpfDecodeError(
            f"Contract version mismatch: got version {header.version}, expected {TRACETREE_EVENT_VERSION}"
        )

    if header.size != len(data):
        raise EbpfDecodeError(
            f"Buffer size mismatch: header specifies {header.size} bytes, but received buffer has {len(data)} bytes"
        )

    struct_cls = EVENT_TYPE_TO_STRUCT.get(header.event_type)
    if struct_cls is None:
        raise EbpfDecodeError(f"Unknown event type: {header.event_type}")

    expected_size = ctypes.sizeof(struct_cls)
    if header.size != expected_size:
        raise EbpfDecodeError(
            f"Struct size mismatch for event type {header.event_type}: expected {expected_size} bytes, header specifies {header.size}"
        )

    event_inst = struct_cls.from_buffer_copy(data)

    base = {
        "version": header.version,
        "event_type": header.event_type,
        "event_name": EVENT_TYPE_NAMES.get(header.event_type, "unknown"),
        "size": header.size,
        "flags": header.flags,
        "is_truncated": bool(header.flags & TRACETREE_FLAG_TRUNCATED),
        "cpu": header.cpu,
        "ts_ns": header.ts_ns,
        "start_time_ns": header.start_time_ns,
        "cgroup_id": header.cgroup_id,
        "scope_id": header.scope_id,
        "tgid": header.tgid,
        "tid": header.tid,
        "ppid": header.ppid,
        "uid": header.uid,
        "comm": _decode_string(bytes(header.comm), 16),
    }

    if header.event_type == TRACETREE_EVENT_EXEC:
        base.update({
            "retval": event_inst.retval,
            "filename_len": event_inst.filename_len,
            "argv_len": event_inst.argv_len,
            "filename": _decode_string(bytes(event_inst.filename), event_inst.filename_len),
            "argv": _decode_string(bytes(event_inst.argv), event_inst.argv_len),
        })

    elif header.event_type == TRACETREE_EVENT_OPENAT:
        base.update({
            "dfd": event_inst.dfd,
            "flags_raw": event_inst.flags,
            "mode": event_inst.mode,
            "retval": event_inst.retval,
            "path_len": event_inst.path_len,
            "path": _decode_string(bytes(event_inst.path), event_inst.path_len),
        })

    elif header.event_type == TRACETREE_EVENT_CONNECT:
        family = event_inst.family
        port = event_inst.port
        addr_bytes = bytes(event_inst.addr)
        dest_str = ""

        # Format address based on family
        if family == 2:  # AF_INET (IPv4)
            try:
                dest_str = f"{socket.inet_ntop(socket.AF_INET, addr_bytes[:4])}:{port}"
            except Exception:
                dest_str = f"ipv4_err:{port}"
        elif family in (10, 28):  # AF_INET6 (10 Linux, 28 Darwin/BSD)
            try:
                dest_str = f"[{socket.inet_ntop(socket.AF_INET6, addr_bytes)}]:{port}"
            except Exception:
                dest_str = f"[ipv6_err]:{port}"
        elif family == 1:  # AF_UNIX
            unix_p = _decode_string(bytes(event_inst.unix_path), event_inst.unix_path_len)
            dest_str = unix_p if unix_p else "unix_socket"
        else:
            if event_inst.addr_class == TRACETREE_ADDR_UNIX:
                unix_p = _decode_string(bytes(event_inst.unix_path), event_inst.unix_path_len)
                dest_str = unix_p if unix_p else "unix_socket"
            else:
                dest_str = f"family_{family}:{port}"

        base.update({
            "sockfd": event_inst.sockfd,
            "retval": event_inst.retval,
            "family": family,
            "port": port,
            "addr_class": event_inst.addr_class,
            "addr_bytes": addr_bytes,
            "destination": dest_str,
            "unix_path": _decode_string(bytes(event_inst.unix_path), event_inst.unix_path_len),
        })

    elif header.event_type == TRACETREE_EVENT_FORK:
        base.update({
            "child_tgid": event_inst.child_tgid,
            "child_tid": event_inst.child_tid,
            "child_start_time_ns": event_inst.child_start_time_ns,
            "clone_flags": event_inst.clone_flags,
        })

    elif header.event_type == TRACETREE_EVENT_PTRACE:
        base.update({
            "request": event_inst.request,
            "target_pid": event_inst.target_pid,
            "addr": event_inst.addr,
            "data": event_inst.data,
            "retval": event_inst.retval,
        })

    elif header.event_type == TRACETREE_EVENT_EXIT:
        base.update({
            "exit_code": event_inst.exit_code,
            "signal": event_inst.signal,
            "is_group_exit": bool(event_inst.is_group_exit),
        })

    elif header.event_type == TRACETREE_EVENT_LOST:
        base.update({
            "lost_count": event_inst.lost_count,
            "window_start_ns": event_inst.window_start_ns,
            "window_end_ns": event_inst.window_end_ns,
            "reason_code": event_inst.reason_code,
        })

    return base


def encode_event(
    event_type: int,
    header_fields: Dict[str, Any],
    payload_fields: Dict[str, Any],
) -> bytes:
    """
    Synthesize raw binary eBPF event bytes for testing or emulation.
    Calculates size automatically and zero-fills all explicit padding.
    """
    struct_cls = EVENT_TYPE_TO_STRUCT.get(event_type)
    if struct_cls is None:
        raise ValueError(f"Unknown event type {event_type}")

    total_size = ctypes.sizeof(struct_cls)
    inst = struct_cls()
    ctypes.memset(ctypes.byref(inst), 0, total_size)

    # Populate header
    inst.header.version = header_fields.get("version", TRACETREE_EVENT_VERSION)
    inst.header.event_type = event_type
    inst.header.size = header_fields.get("size", total_size)
    inst.header.flags = header_fields.get("flags", 0)
    inst.header.cpu = header_fields.get("cpu", 0)
    inst.header.ts_ns = header_fields.get("ts_ns", 0)
    inst.header.start_time_ns = header_fields.get("start_time_ns", 0)
    inst.header.cgroup_id = header_fields.get("cgroup_id", 0)
    inst.header.scope_id = header_fields.get("scope_id", 0)
    inst.header.tgid = header_fields.get("tgid", 0)
    inst.header.tid = header_fields.get("tid", 0)
    inst.header.ppid = header_fields.get("ppid", 0)
    inst.header.uid = header_fields.get("uid", 0)

    comm_b = header_fields.get("comm", "").encode("utf-8")[:15]
    inst.header.comm = comm_b

    # Populate payload
    if event_type == TRACETREE_EVENT_EXEC:
        inst.retval = payload_fields.get("retval", 0)
        fn_b = payload_fields.get("filename", "").encode("utf-8")[:TRACETREE_PATH_MAX - 1]
        argv_b = payload_fields.get("argv", "").encode("utf-8")[:TRACETREE_ARGV_MAX - 1]
        inst.filename_len = payload_fields.get("filename_len", len(fn_b))
        inst.argv_len = payload_fields.get("argv_len", len(argv_b))
        inst.filename = fn_b
        inst.argv = argv_b

    elif event_type == TRACETREE_EVENT_OPENAT:
        inst.dfd = payload_fields.get("dfd", -100)  # AT_FDCWD
        inst.flags = payload_fields.get("flags", 0)
        inst.mode = payload_fields.get("mode", 0)
        inst.retval = payload_fields.get("retval", 0)
        path_b = payload_fields.get("path", "").encode("utf-8")[:TRACETREE_PATH_MAX - 1]
        inst.path_len = payload_fields.get("path_len", len(path_b))
        inst.path = path_b

    elif event_type == TRACETREE_EVENT_CONNECT:
        inst.sockfd = payload_fields.get("sockfd", 3)
        inst.retval = payload_fields.get("retval", 0)
        inst.family = payload_fields.get("family", 2)
        inst.port = payload_fields.get("port", 80)
        inst.addr_class = payload_fields.get("addr_class", TRACETREE_ADDR_PUBLIC)
        addr_bytes = payload_fields.get("addr_bytes", b"\x00" * 16)
        for i in range(min(16, len(addr_bytes))):
            inst.addr[i] = addr_bytes[i]
        unix_b = payload_fields.get("unix_path", "").encode("utf-8")[:TRACETREE_UNIX_PATH_MAX - 1]
        inst.unix_path_len = payload_fields.get("unix_path_len", len(unix_b))
        inst.unix_path = unix_b

    elif event_type == TRACETREE_EVENT_FORK:
        inst.child_tgid = payload_fields.get("child_tgid", 0)
        inst.child_tid = payload_fields.get("child_tid", 0)
        inst.child_start_time_ns = payload_fields.get("child_start_time_ns", 0)
        inst.clone_flags = payload_fields.get("clone_flags", 0)

    elif event_type == TRACETREE_EVENT_PTRACE:
        inst.request = payload_fields.get("request", 0)
        inst.target_pid = payload_fields.get("target_pid", 0)
        inst.addr = payload_fields.get("addr", 0)
        inst.data = payload_fields.get("data", 0)
        inst.retval = payload_fields.get("retval", 0)

    elif event_type == TRACETREE_EVENT_EXIT:
        inst.exit_code = payload_fields.get("exit_code", 0)
        inst.signal = payload_fields.get("signal", 0)
        inst.is_group_exit = 1 if payload_fields.get("is_group_exit", False) else 0

    elif event_type == TRACETREE_EVENT_LOST:
        inst.lost_count = payload_fields.get("lost_count", 0)
        inst.window_start_ns = payload_fields.get("window_start_ns", 0)
        inst.window_end_ns = payload_fields.get("window_end_ns", 0)
        inst.reason_code = payload_fields.get("reason_code", TRACETREE_LOST_RESERVE_FAIL)

    return bytes(inst)


ADDR_CLASS_NAMES = {
    TRACETREE_ADDR_LOOPBACK: "loopback",
    TRACETREE_ADDR_PRIVATE: "private",
    TRACETREE_ADDR_PUBLIC: "public",
    TRACETREE_ADDR_UNIX: "unix",
    TRACETREE_ADDR_OTHER: "other",
}

LOST_REASON_NAMES = {
    TRACETREE_LOST_RESERVE_FAIL: "ringbuf_full",
    TRACETREE_LOST_MEM_LIMIT: "mem_limit",
    TRACETREE_LOST_FILTER_DROP: "filter_drop",
}


def map_ebpf_to_parsed_data(
    events: List[Union[bytes, Dict[str, Any]]]
) -> Dict[str, Any]:
    """
    Transform a stream of eBPF events (raw bytes or decoded dicts) into the exact
    parsed_data dictionary expected by monitor.parser and graph.builder.

    Output schema:
    {
        "processes": {pid: {"pid": pid, "command": cmd, "children": [], "network": [], "files": [], "syscall_counts": {}}},
        "parent_map": {child_pid: parent_pid},
        "events": [{ "pid": pid, "type": evt_type, "target": target, "severity": sev, "details": details, "timestamp": str, "sequence_id": int, "relative_ms": float, ... }],
        "flags": [str, ...],
        "network_destinations": [str, ...],
        "total_severity_score": float,
        "has_timestamps": bool,
        "event_count": int,
    }
    """
    decoded_events: List[Dict[str, Any]] = []
    for item in events:
        if isinstance(item, (bytes, bytearray)):
            decoded_events.append(decode_event(bytes(item)))
        elif isinstance(item, dict):
            decoded_events.append(item)
        else:
            raise TypeError(f"Expected bytes or dict event, got {type(item)}")

    processes: Dict[str, Dict[str, Any]] = {}
    parent_map: Dict[str, str] = {}
    syscalls_executed: List[Dict[str, Any]] = []
    suspicious_flags: List[str] = []
    network_destinations: List[str] = []
    total_severity = 0.0

    # Disambiguate process keys across PID reuse via composite key (tgid, start_time_ns)
    # The first incarnation of a tgid retains the bare "tgid" string (e.g. "1001") for strace compatibility.
    # Subsequent incarnations of the same tgid receive a disambiguated key: f"{tgid}#{start_time_ns}".
    pid_incarnation_map: Dict[Tuple[int, int], str] = {}
    seen_tgids: Dict[int, int] = {}

    def get_proc_key(t_id: int, s_time: int) -> str:
        comp_key = (t_id, s_time)
        if comp_key in pid_incarnation_map:
            return pid_incarnation_map[comp_key]
        if t_id not in seen_tgids:
            key = str(t_id)
            seen_tgids[t_id] = s_time
        else:
            prev_s_time = seen_tgids[t_id]
            if prev_s_time == 0 and s_time != 0:
                seen_tgids[t_id] = s_time
                key = str(t_id)
            elif s_time == prev_s_time or s_time == 0:
                key = str(t_id)
            else:
                key = f"{t_id}#{s_time}"
        pid_incarnation_map[comp_key] = key
        return key

    # Identify the index of the first LOST event in stream order (if any)
    first_lost_idx: Optional[int] = None
    for idx, evt in enumerate(decoded_events):
        if evt.get("event_type") == TRACETREE_EVENT_LOST:
            first_lost_idx = idx
            break

    # Pass 1: Identify all EXEC indices per process identity (tgid, start_time_ns)
    first_exec_indices: Dict[Tuple[int, int], int] = {}
    exec_indices_by_ident: Dict[Tuple[int, int], List[int]] = {}
    for idx, evt in enumerate(decoded_events):
        if evt.get("event_type") == TRACETREE_EVENT_EXEC:
            ident = (evt.get("tgid", 0), evt.get("start_time_ns", 0))
            if ident not in first_exec_indices:
                first_exec_indices[ident] = idx
            exec_indices_by_ident.setdefault(ident, []).append(idx)

    # Pass 1b: Propagate pre_exec provenance from pre_exec parents to un-execed
    # fork children so their events (e.g., EXIT) stay isolated from workload stats.
    pre_exec_unexeced_idents: Set[Tuple[int, int]] = set()
    changed = True
    while changed:
        changed = False
        for idx, evt in enumerate(decoded_events):
            if evt.get("event_type") != TRACETREE_EVENT_FORK:
                continue
            p_ident = (evt.get("tgid", 0), evt.get("start_time_ns", 0))
            p_is_pre_exec = (
                (p_ident in first_exec_indices and idx < first_exec_indices[p_ident])
                or (p_ident in pre_exec_unexeced_idents)
            )
            if p_is_pre_exec:
                c_ident = (evt.get("child_tgid", 0), evt.get("child_start_time_ns", 0))
                if c_ident not in first_exec_indices and c_ident not in pre_exec_unexeced_idents:
                    pre_exec_unexeced_idents.add(c_ident)
                    changed = True

    # Track process identities introduced prior to each event (via earlier FORK child or EXEC)
    known_identities: Set[Tuple[int, int]] = set()

    first_ts_ns = decoded_events[0]["ts_ns"] if decoded_events else 0
    sequence_id = 0

    SUSPICIOUS_PORTS = frozenset([
        4444, 4445, 5555, 8888, 9999, 1337, 31337, 1234, 6666, 6667, 6697,
        8443, 1080, 9001, 9030,
    ])

    for evt_idx, evt in enumerate(decoded_events):
        sequence_id += 1
        tgid = evt["tgid"]
        start_time_ns = evt.get("start_time_ns", 0)
        base_proc_key = get_proc_key(tgid, start_time_ns)
        evt_signature_tags: List[str] = []

        # Phase attribution: events before the process identity's first EXEC (or on an
        # un-execed child forked during pre_exec) are "pre_exec". Events at or after
        # first EXEC are "post_exec". Other un-execed identities get "unknown".
        ident = (tgid, start_time_ns)
        is_unexeced_pre_exec = ident in pre_exec_unexeced_idents
        if is_unexeced_pre_exec:
            phase = "pre_exec"
        elif ident not in first_exec_indices:
            phase = "unknown"
        elif evt_idx < first_exec_indices[ident]:
            phase = "pre_exec"
        else:
            phase = "post_exec"

        # Isolate pre-exec runtime-init activity onto <proc_key>#pre_exec so container runtime
        # setup (e.g. runc:[2:INIT]) never pollutes post-exec workload node metadata.
        # Un-execed fork children spawned in pre_exec keep base_proc_key (matching parent_map)
        # with pre_exec_only=True and no exec_target.
        pid_str = (
            f"{base_proc_key}#pre_exec"
            if (phase == "pre_exec" and not is_unexeced_pre_exec)
            else base_proc_key
        )

        ts_ns = evt.get("ts_ns", 0)
        relative_ms = ((ts_ns - first_ts_ns) / 1_000_000.0) if first_ts_ns > 0 else 0.0
        time_str = f"+{relative_ms:.3f}ms"

        # Initialize process record
        if pid_str not in processes:
            if phase == "pre_exec" and not is_unexeced_pre_exec:
                raw_comm = evt.get("comm") or f"PID:{base_proc_key}"
                processes[pid_str] = {
                    "pid": pid_str,
                    "command": f"{raw_comm} (runtime-init)",
                    "type": "runtime_init",
                    "phase": "pre_exec",
                    "exec_target": base_proc_key,
                    "children": [],
                    "network": [],
                    "files": [],
                    "file_entries": [],
                    "syscall_counts": {},
                }
            else:
                proc_entry: Dict[str, Any] = {
                    "pid": pid_str,
                    "command": evt.get("comm") or f"PID:{pid_str}",
                    "type": "process",
                    "children": [],
                    "network": [],
                    "files": [],
                    "file_entries": [],
                    "syscall_counts": {},
                }
                if is_unexeced_pre_exec:
                    proc_entry["phase"] = "pre_exec"
                    proc_entry["pre_exec_only"] = True
                processes[pid_str] = proc_entry
        proc = processes[pid_str]

        evt_type = evt.get("event_type")
        evt_name = evt.get("event_name", "unknown")
        proc["syscall_counts"][evt_name] = proc["syscall_counts"].get(evt_name, 0) + 1

        target = ""
        severity = 0.0
        details: Dict[str, Any] = {
            "cgroup_id": evt.get("cgroup_id", 0),
            "scope_id": evt.get("scope_id", 0),
            "tid": evt.get("tid", 0),
            "start_time_ns": start_time_ns,
            "cpu": evt.get("cpu", 0),
            "phase": phase,
        }

        if evt_type == TRACETREE_EVENT_EXEC:
            known_identities.add(ident)
            target = evt.get("filename", "")
            argv_str = evt.get("argv", "")
            argv_cmd = argv_str.split()[0] if argv_str else ""
            if target:
                proc["command"] = target.split("/")[-1]
                name_unverified = False
            else:
                proc["command"] = argv_cmd or proc["command"]
                name_unverified = True

            is_benign = bool(target) and (target in BENIGN_BINARIES or evt.get("retval", 0) < 0)
            if not is_benign:
                if target:
                    severity = 7.0
                    suspicious_flags.append(f"Process {pid_str} spawned unexpected binary: {target}")
                else:
                    severity = 1.0
                    suspicious_flags.append("execve_filename_unreadable")
                    evt_signature_tags.append("execve_filename_unreadable")

            details.update({
                "retval": evt.get("retval", 0),
                "argv": argv_str,
                "benign": is_benign,
                "execve_filename_unreadable": not bool(target),
                "name_unverified": name_unverified,
                "display_name_unverified": name_unverified,
            })
            if not target:
                details["flags"] = ["execve_filename_unreadable"]

        elif evt_type == TRACETREE_EVENT_OPENAT:
            raw_path = evt.get("path", "")
            dfd = evt.get("dfd", -100)
            is_at_fdcwd_sensitive = (
                dfd == -100
                and not raw_path.startswith("/")
                and is_sensitive_path(raw_path)
            )
            is_unresolved = not raw_path.startswith("/") and not is_at_fdcwd_sensitive
            raw_sensitive = False
            if is_unresolved:
                target = (
                    f"relative to cwd: {raw_path}"
                    if dfd == -100
                    else f"relative to fd {dfd}: {raw_path}"
                )
                sensitive = False
                severity = 0.0
            else:
                target = raw_path
                raw_sensitive = is_sensitive_path(target)
                if phase == "pre_exec":
                    sensitive = False
                    severity = 0.0
                else:
                    sensitive = raw_sensitive
                    if sensitive:
                        severity = 8.0
                        suspicious_flags.append(
                            f"Process {pid_str} attempted access to sensitive path: {target}"
                        )
                    elif target == "/etc/passwd" or raw_path == "/etc/passwd":
                        sensitive = False
                        severity = 1.0

            if target and target not in proc["files"]:
                proc["files"].append(target)
            proc.setdefault("file_entries", []).append({
                "path": target,
                "raw_path": raw_path,
                "dfd": dfd,
                "phase": phase,
                "relative_unresolved": is_unresolved,
            })
            details.update({
                "sensitive": sensitive,
                "dfd": dfd,
                "raw_path": raw_path,
                "relative_unresolved": is_unresolved,
                "flags": evt.get("flags_raw", 0),
                "mode": evt.get("mode", 0),
                # Kernel openat handler traces at sys_enter where retval is 0 and carries no result;
                # mark as attempt rather than treating retval == 0 as successful open.
                "retval": None,
                "attempt": True,
            })
            if phase == "pre_exec":
                details["runtime_init_sensitive_match"] = raw_sensitive

        elif evt_type == TRACETREE_EVENT_CONNECT:
            target = evt.get("destination", "")
            if target and target not in proc["network"]:
                proc["network"].append(target)
            if phase != "pre_exec" and target and target not in network_destinations:
                network_destinations.append(target)

            addr_class = evt.get("addr_class", TRACETREE_ADDR_OTHER)
            category = "unknown"
            risk_score = 0.0

            # Check for cloud metadata address (169.254.169.254 or ::ffff:169.254.169.254)
            addr_bytes = bytes(evt.get("addr_bytes", b"\x00" * 16))
            is_metadata = (
                addr_bytes[:4] == b"\xa9\xfe\xa9\xfe"
                or (addr_bytes[:12] == b"\x00" * 10 + b"\xff\xff" and addr_bytes[12:16] == b"\xa9\xfe\xa9\xfe")
                or "169.254.169.254" in target
            )

            is_suspicious_match = False
            if is_metadata:
                category = "cloud_metadata"
                is_suspicious_match = True
                if phase != "pre_exec":
                    risk_score = 10.0
                    severity = 10.0
                    suspicious_flags.append(
                        f"Cloud metadata service access detected (attempt) in PID {pid_str}: {target}"
                    )
            elif addr_class == TRACETREE_ADDR_LOOPBACK:
                category = "loopback"
            elif addr_class == TRACETREE_ADDR_PRIVATE:
                category = "private"
            elif addr_class == TRACETREE_ADDR_PUBLIC:
                category = "public"
                port = evt.get("port", 0)
                if port in SUSPICIOUS_PORTS:
                    is_suspicious_match = True
                if phase != "pre_exec":
                    risk_score = 5.0
                    severity = 5.0
                    if port in SUSPICIOUS_PORTS:
                        risk_score = 9.0
                        severity = 9.0
                        suspicious_flags.append(
                            f"Process {pid_str} attempted connection to suspicious port: {port}"
                        )
            elif addr_class == TRACETREE_ADDR_UNIX:
                category = "unix"

            details.update({
                "category": category,
                "risk_score": risk_score,
                "port": evt.get("port", 0),
                "family": evt.get("family", 0),
                "addr_class": addr_class,
                "addr_class_name": ADDR_CLASS_NAMES.get(addr_class, "unknown"),
                "is_cloud_metadata": is_metadata,
                "sockfd": evt.get("sockfd", 0),
                # Kernel connect handler traces at sys_enter where retval is 0 and carries no result;
                # mark as attempt rather than treating retval == 0 as established connection.
                "retval": None,
                "attempt": True,
            })
            if phase == "pre_exec":
                details["runtime_init_suspicious_match"] = is_suspicious_match

        elif evt_type == TRACETREE_EVENT_FORK:
            child_tgid = evt.get("child_tgid", 0)
            child_start_time_ns = evt.get("child_start_time_ns", 0)
            child_key = get_proc_key(child_tgid, child_start_time_ns)
            target = f"child_pid={child_key}"
            parent_map[child_key] = pid_str
            if child_key not in proc["children"]:
                proc["children"].append(child_key)
            child_ident = (child_tgid, child_start_time_ns)
            if child_key not in processes:
                child_proc: Dict[str, Any] = {
                    "pid": child_key,
                    "command": "forked",
                    "type": "process",
                    "children": [],
                    "network": [],
                    "files": [],
                    "syscall_counts": {},
                }
                if child_ident in pre_exec_unexeced_idents:
                    child_proc["phase"] = "pre_exec"
                    child_proc["pre_exec_only"] = True
                processes[child_key] = child_proc
            known_identities.add(child_ident)

            # Check if child later has an EXEC in stream
            child_exec_indices = exec_indices_by_ident.get(child_ident, [])
            has_later_exec = any(exec_idx > evt_idx for exec_idx in child_exec_indices)
            if first_lost_idx is not None and evt_idx > first_lost_idx and not has_later_exec:
                tag = "after_gap_no_exec"
                evt_signature_tags.append(tag)
                suspicious_flags.append(tag)
                proc.setdefault("signature_tags", []).append(tag)
                proc.setdefault("flags", []).append(tag)
                processes[child_key].setdefault("signature_tags", []).append(tag)
                processes[child_key].setdefault("flags", []).append(tag)

            severity = 0.0 if phase == "pre_exec" else 0.5
            details.update({
                "child_tgid": child_tgid,
                "child_tid": evt.get("child_tid", 0),
                "child_start_time_ns": child_start_time_ns,
                "clone_flags": evt.get("clone_flags", 0),
            })
            if evt_signature_tags:
                details["flags"] = list(evt_signature_tags)

        elif evt_type == TRACETREE_EVENT_PTRACE:
            target = f"target_pid={evt.get('target_pid')},req={evt.get('request')}"
            if phase == "pre_exec":
                severity = 0.0
            else:
                severity = 9.0
                suspicious_flags.append(f"ptrace syscall detected in PID {pid_str} — anti-analysis / code injection")
            details.update({
                "request": evt.get("request", 0),
                "target_pid": evt.get("target_pid", 0),
                "addr": evt.get("addr", 0),
                "data": evt.get("data", 0),
                "retval": evt.get("retval", 0),
            })
            if phase == "pre_exec":
                details["runtime_init_suspicious_match"] = True

        elif evt_type == TRACETREE_EVENT_EXIT:
            target = f"exit_code={evt.get('exit_code')}"
            severity = 0.0
            if (
                first_lost_idx is not None
                and evt_idx > first_lost_idx
                and ident not in known_identities
            ):
                tag = "after_gap_unknown_origin"
                evt_signature_tags.append(tag)
                suspicious_flags.append(tag)
                proc.setdefault("signature_tags", []).append(tag)
                proc.setdefault("flags", []).append(tag)

            known_identities.add(ident)
            details.update({
                "exit_code": evt.get("exit_code", 0),
                "signal": evt.get("signal", 0),
                "is_group_exit": evt.get("is_group_exit", False),
            })
            if evt_signature_tags:
                details["flags"] = list(evt_signature_tags)

        elif evt_type == TRACETREE_EVENT_LOST:
            # NOTE: lost_count in current captures may be inflated by a known
            # kernel-side double count that is being fixed, and must not be
            # used as an exact figure.
            lost_count = evt.get("lost_count", 0)
            reason_code = evt.get("reason_code", 0)
            reason_str = LOST_REASON_NAMES.get(reason_code, f"code_{reason_code}")
            w_start = evt.get("window_start_ns", 0)
            w_end = evt.get("window_end_ns", 0)
            target = f"lost_count={lost_count},reason={reason_code}"
            severity = 5.0
            suspicious_flags.append(
                f"Telemetry loss detected: {lost_count} events dropped (reason {reason_code}: {reason_str})"
            )
            details.update({
                "lost_count": lost_count,
                "window_start_ns": w_start,
                "window_end_ns": w_end,
                "reason_code": reason_code,
                "reason_str": reason_str,
            })
            # Gap marker in graph: synthetic node with type="gap" and edge label="telemetry_gap"
            gap_id = f"gap_{pid_str}_{sequence_id}"
            processes[gap_id] = {
                "pid": gap_id,
                "command": f"[GAP: {lost_count} events lost ({reason_str})]",
                "type": "gap",
                "severity": severity,
                "children": [],
                "network": [],
                "files": [],
                "syscall_counts": {"lost": 1},
            }
            parent_map[gap_id] = pid_str
            if gap_id not in proc["children"]:
                proc["children"].append(gap_id)

        total_severity += severity

        # Build output event compatible with monitor.parser._make_event
        out_event = {
            "pid": pid_str,
            "type": evt_name,
            "target": target,
            "severity": severity,
            "details": details,
            "timestamp": time_str,
            "sequence_id": sequence_id,
            "relative_ms": round(relative_ms, 2),
            "tgid": evt.get("tgid", 0),
            "tid": evt.get("tid", 0),
            "start_time_ns": start_time_ns,
            "cgroup_id": evt.get("cgroup_id", 0),
            "scope_id": evt.get("scope_id", 0),
            "cpu": evt.get("cpu", 0),
            "addr_class": evt.get("addr_class") if evt_type == TRACETREE_EVENT_CONNECT else None,
            "addr_class_name": ADDR_CLASS_NAMES.get(evt.get("addr_class")) if evt_type == TRACETREE_EVENT_CONNECT else None,
            "is_cloud_metadata": is_metadata if evt_type == TRACETREE_EVENT_CONNECT else False,
            "phase": phase,
        }
        if evt_signature_tags:
            out_event["signature_tags"] = list(evt_signature_tags)
            out_event["flags"] = list(evt_signature_tags)
            out_event["tags"] = list(evt_signature_tags)
        syscalls_executed.append(out_event)

    return {
        "processes": processes,
        "parent_map": parent_map,
        "events": syscalls_executed,
        "flags": list(set(suspicious_flags)),
        "network_destinations": network_destinations,
        "total_severity_score": round(total_severity, 2),
        "has_timestamps": bool(decoded_events),
        "event_count": len(syscalls_executed),
    }
