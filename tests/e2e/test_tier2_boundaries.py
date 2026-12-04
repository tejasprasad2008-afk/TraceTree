"""
Tier 2 Boundary, Corner & Negative Tests (FE1..FE7): >= 5 tests per feature.

Covers exact buffer/length boundaries (255/256, 511/512, 107/108, 15/16),
invalid UTF-8, dfd != -100 vs dfd == -100 (M2-gated), start_time_ns==0 PID reuse,
LOST reason codes, buffer caps, TRCE+CRC32 framing (M2-gated), loader errors,
and CLI fail-fast contracts.
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

from graph.builder import build_cascade_graph
from ml.detector import clear_model_cache, detect_anomaly
from monitor.ebpf_engine import (
    BoundedStderrBuffer,
    EbpfEngine,
    EbpfLoaderError,
    decode_stream,
)
from monitor.ebpf_schema import (
    TRACETREE_ADDR_OTHER,
    TRACETREE_ADDR_PRIVATE,
    TRACETREE_ADDR_PUBLIC,
    TRACETREE_ADDR_UNIX,
    TRACETREE_ARGV_MAX,
    TRACETREE_EVENT_CONNECT,
    TRACETREE_EVENT_EXEC,
    TRACETREE_EVENT_EXIT,
    TRACETREE_EVENT_FORK,
    TRACETREE_EVENT_LOST,
    TRACETREE_EVENT_OPENAT,
    TRACETREE_EVENT_PTRACE,
    TRACETREE_FLAG_TRUNCATED,
    TRACETREE_PATH_MAX,
    TRACETREE_UNIX_PATH_MAX,
    EventExec,
    EventHeader,
    decode_event,
    encode_event,
    map_ebpf_to_parsed_data,
)
from tests.e2e.conftest import (
    _find_bpftool_binary,
    build_trce_frame,
    check_bpftool_zero_leaks,
    run_cli_subprocess,
    supports_at_fdcwd_relative_handling,
    supports_trce_framing,
)

pytestmark = pytest.mark.e2e


# =========================================================================== #
# FE1 Boundaries: Process Execution
# =========================================================================== #


def test_fe1_bva_filename_255_vs_256_bounds() -> None:
    fn_255 = "/" + ("a" * 254)
    assert len(fn_255) == TRACETREE_PATH_MAX - 1
    raw_255 = encode_event(
        TRACETREE_EVENT_EXEC,
        {"tgid": 10, "ts_ns": 100},
        {"filename": fn_255, "argv": "ok"},
    )
    dec_255 = decode_event(raw_255)
    assert dec_255["filename"] == fn_255
    assert dec_255["filename_len"] == 255

    fn_260 = "/" + ("b" * 259)
    raw_260 = encode_event(
        TRACETREE_EVENT_EXEC,
        {"tgid": 10, "ts_ns": 101, "flags": TRACETREE_FLAG_TRUNCATED},
        {"filename": fn_260, "argv": "ok"},
    )
    dec_260 = decode_event(raw_260)
    assert len(dec_260["filename"]) == 255
    assert dec_260["is_truncated"] is True


def test_fe1_bva_argv_511_vs_512_bounds() -> None:
    argv_511 = "X" * (TRACETREE_ARGV_MAX - 1)
    raw_511 = encode_event(
        TRACETREE_EVENT_EXEC,
        {"tgid": 11, "ts_ns": 100},
        {"filename": "/bin/echo", "argv": argv_511},
    )
    dec_511 = decode_event(raw_511)
    assert len(dec_511["argv"]) == 511
    assert dec_511["is_truncated"] is False

    argv_700 = "Y" * 700
    raw_700 = encode_event(
        TRACETREE_EVENT_EXEC,
        {"tgid": 11, "ts_ns": 101, "flags": TRACETREE_FLAG_TRUNCATED},
        {"filename": "/bin/echo", "argv": argv_700},
    )
    dec_700 = decode_event(raw_700)
    assert len(dec_700["argv"]) == 511
    assert dec_700["is_truncated"] is True


def test_fe1_bva_comm_15_vs_16_truncation() -> None:
    comm_15 = "123456789012345"
    comm_20 = "12345678901234567890"
    dec_15 = decode_event(
        encode_event(TRACETREE_EVENT_EXIT, {"tgid": 12, "comm": comm_15}, {"exit_code": 0})
    )
    dec_20 = decode_event(
        encode_event(TRACETREE_EVENT_EXIT, {"tgid": 12, "comm": comm_20}, {"exit_code": 0})
    )
    assert dec_15["comm"] == comm_15
    assert dec_20["comm"] == comm_20[:15]


def test_fe1_invalid_utf8_in_exec_buffers_decodes_safely() -> None:
    raw = bytearray(
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 13, "ts_ns": 100},
            {"filename": "/bin/sh", "argv": "test"},
        )
    )
    inst = EventExec.from_buffer_copy(raw)
    # Inject invalid UTF-8 bytes directly into filename/argv fields
    inst.filename = b"/tmp/\xff\xfe\xfd"
    inst.filename_len = 8
    inst.argv = b"arg_\x80\x81"
    inst.argv_len = 6
    dec = decode_event(bytes(inst))
    assert "\ufffd" in dec["filename"]
    assert "\ufffd" in dec["argv"]


def test_fe1_many_args_truncated_bit_preserved_across_shim_pipe(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    args_16 = " ".join(f"a{i}" for i in range(16))
    scenario = {
        "events": [
            {
                "event_type": TRACETREE_EVENT_EXEC,
                "header": {"tgid": 14, "ts_ns": 100, "flags": TRACETREE_FLAG_TRUNCATED, "comm": "echo"},
                "payload": {"filename": "/bin/echo", "argv": " ".join(f"a{i}" for i in range(8)), "retval": 0},
            }
        ]
    }
    monkeypatch.setenv("TRACETREE_SHIM_SCENARIO", json.dumps(scenario))
    eng = EbpfEngine(cgroup_id=101, loader_path=shim_loader_path, check_platform=False)
    parsed = eng.run(timeout=5.0)
    assert eng.raw_events[0]["is_truncated"] is True
    assert len(eng.raw_events[0]["argv"]) < len(args_16)
    assert parsed["event_count"] == 1


# =========================================================================== #
# FE2 Boundaries: File Access
# =========================================================================== #


def test_fe2_bva_openat_path_255_vs_256() -> None:
    p_255 = "/tmp/" + ("p" * 250)
    assert len(p_255) == 255
    dec_255 = decode_event(
        encode_event(TRACETREE_EVENT_OPENAT, {"tgid": 20, "ts_ns": 10}, {"dfd": -100, "path": p_255})
    )
    assert dec_255["path"] == p_255

    p_300 = "/tmp/" + ("q" * 295)
    dec_300 = decode_event(
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 20, "ts_ns": 11, "flags": TRACETREE_FLAG_TRUNCATED},
            {"dfd": -100, "path": p_300},
        )
    )
    assert len(dec_300["path"]) == 255
    assert dec_300["is_truncated"] is True


def test_fe2_at_fdcwd_relative_numeric_path_v1_and_m2_aware() -> None:
    evts = [
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 21, "ts_ns": 100, "start_time_ns": 1, "comm": "sh"},
            {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 21, "ts_ns": 200, "start_time_ns": 1, "comm": "sh"},
            {"dfd": -100, "path": "11", "flags": 0, "mode": 0},
        ),
    ]
    parsed = map_ebpf_to_parsed_data(evts)
    open_evt = [e for e in parsed["events"] if e["type"] == "openat"][0]
    assert open_evt["severity"] == 0.0
    assert open_evt["details"]["dfd"] == -100
    if supports_at_fdcwd_relative_handling():
        assert (
            open_evt["details"].get("relative_cwd")
            or open_evt["details"].get("relative_unresolved")
            or open_evt["target"].startswith("relative")
        )
    else:
        assert open_evt["target"] == "11"


def test_fe2_non_at_fdcwd_numeric_path_11_creates_relative_unresolved_node() -> None:
    evts = [
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 22, "ts_ns": 100, "comm": "runc"},
            {"dfd": 11, "path": "5", "flags": 0, "mode": 0},
        )
    ]
    parsed = map_ebpf_to_parsed_data(evts)
    graph = build_cascade_graph(parsed)
    assert parsed["events"][0]["target"] == "relative to fd 11: 5"
    assert parsed["events"][0]["severity"] == 0.0
    rel = [n for n in graph["nodes"] if n["data"]["id"] == "relative_unresolved_fd11_5"]
    assert len(rel) == 1
    assert rel[0]["data"]["type"] == "relative_unresolved"


def test_fe2_empty_openat_path_boundary() -> None:
    parsed = map_ebpf_to_parsed_data([
        encode_event(TRACETREE_EVENT_OPENAT, {"tgid": 23, "ts_ns": 10}, {"dfd": -100, "path": ""})
    ])
    evt = parsed["events"][0]
    assert evt["details"]["raw_path"] == ""
    assert evt["severity"] == 0.0
    assert evt["details"]["sensitive"] is False
    if supports_at_fdcwd_relative_handling():
        assert evt["target"] == "relative to cwd: "
        assert evt["details"]["relative_unresolved"] is True
    else:
        assert evt["target"] == ""


def test_fe2_openat_path_len_bounds_trailing_bytes() -> None:
    raw = encode_event(
        TRACETREE_EVENT_OPENAT,
        {"tgid": 24, "ts_ns": 10},
        {"dfd": -100, "path": "/etc/passwd", "path_len": 4},
    )
    dec = decode_event(raw)
    assert dec["path"] == "/etc"


# =========================================================================== #
# FE3 Boundaries: Network Connections
# =========================================================================== #


def test_fe3_bva_unix_path_107_vs_108() -> None:
    u_107 = "/" + ("u" * 106)
    assert len(u_107) == TRACETREE_UNIX_PATH_MAX - 1
    dec_107 = decode_event(
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 30, "ts_ns": 10},
            {"family": 1, "addr_class": TRACETREE_ADDR_UNIX, "unix_path": u_107},
        )
    )
    assert dec_107["unix_path"] == u_107

    u_120 = "/" + ("v" * 119)
    dec_120 = decode_event(
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 30, "ts_ns": 11, "flags": TRACETREE_FLAG_TRUNCATED},
            {"family": 1, "addr_class": TRACETREE_ADDR_UNIX, "unix_path": u_120},
        )
    )
    assert len(dec_120["unix_path"]) == 107
    assert dec_120["is_truncated"] is True


def test_fe3_ipv4_mapped_ipv6_cloud_metadata_detected() -> None:
    mapped = b"\x00" * 10 + b"\xff\xff" + socket.inet_aton("169.254.169.254")
    parsed = map_ebpf_to_parsed_data([
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 31, "ts_ns": 10},
            {"family": 10, "port": 80, "addr_class": TRACETREE_ADDR_PRIVATE, "addr_bytes": mapped},
        )
    ])
    evt = parsed["events"][0]
    assert evt["is_cloud_metadata"] is True
    assert evt["severity"] == 10.0
    assert evt["details"]["category"] == "cloud_metadata"


def test_fe3_unknown_family_and_addr_class_other_safe() -> None:
    parsed = map_ebpf_to_parsed_data([
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 32, "ts_ns": 10},
            {"family": 99, "port": 0, "addr_class": TRACETREE_ADDR_OTHER, "addr_bytes": b"\x00" * 16},
        )
    ])
    evt = parsed["events"][0]
    assert evt["target"] == "family_99:0"
    assert evt["severity"] == 0.0
    assert evt["details"]["category"] == "unknown"


def test_fe3_port_zero_and_65535_boundaries() -> None:
    parsed = map_ebpf_to_parsed_data([
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 33, "ts_ns": 10},
            {"family": 2, "port": 0, "addr_class": TRACETREE_ADDR_PUBLIC, "addr_bytes": socket.inet_aton("93.184.216.34") + b"\x00" * 12},
        ),
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 33, "ts_ns": 20},
            {"family": 2, "port": 65535, "addr_class": TRACETREE_ADDR_PUBLIC, "addr_bytes": socket.inet_aton("93.184.216.34") + b"\x00" * 12},
        ),
    ])
    assert parsed["events"][0]["severity"] == 5.0
    assert parsed["events"][1]["severity"] == 5.0
    assert "93.184.216.34:65535" in parsed["network_destinations"]


def test_fe3_public_port_443_vs_suspicious_31337() -> None:
    parsed = map_ebpf_to_parsed_data([
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 34, "ts_ns": 10},
            {"family": 2, "port": 443, "addr_class": TRACETREE_ADDR_PUBLIC, "addr_bytes": socket.inet_aton("1.1.1.1") + b"\x00" * 12},
        ),
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 34, "ts_ns": 20},
            {"family": 2, "port": 31337, "addr_class": TRACETREE_ADDR_PUBLIC, "addr_bytes": socket.inet_aton("1.1.1.1") + b"\x00" * 12},
        ),
    ])
    assert parsed["events"][0]["severity"] == 5.0
    assert parsed["events"][1]["severity"] == 9.0
    assert any("31337" in f for f in parsed["flags"])


# =========================================================================== #
# FE4 Boundaries: Process Lineage & Tracing
# =========================================================================== #


def test_fe4_start_time_ns_zero_collapses_into_bare_pid() -> None:
    parsed = map_ebpf_to_parsed_data([
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 40, "ts_ns": 10, "start_time_ns": 500, "comm": "sh"},
            {"filename": "/bin/sh", "argv": "/bin/sh"},
        ),
        encode_event(
            TRACETREE_EVENT_EXIT,
            {"tgid": 40, "ts_ns": 20, "start_time_ns": 0, "comm": "sh"},
            {"exit_code": 0},
        ),
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 40, "ts_ns": 30, "start_time_ns": 999, "comm": "id"},
            {"filename": "/usr/bin/id", "argv": "id"},
        ),
    ])
    assert "40" in parsed["processes"]
    assert "40#999" in parsed["processes"]
    assert len(parsed["processes"]) == 2


def test_fe4_zero_tgid_and_child_tgid_boundary() -> None:
    parsed = map_ebpf_to_parsed_data([
        encode_event(
            TRACETREE_EVENT_FORK,
            {"tgid": 0, "ts_ns": 10, "start_time_ns": 0},
            {"child_tgid": 0, "child_tid": 0, "child_start_time_ns": 0},
        )
    ])
    assert "0" in parsed["processes"]
    assert parsed["parent_map"]["0"] == "0"


def test_fe4_ptrace_eperm_negative_retval_still_flagged() -> None:
    parsed = map_ebpf_to_parsed_data([
        encode_event(
            TRACETREE_EVENT_PTRACE,
            {"tgid": 42, "ts_ns": 10},
            {"request": 16, "target_pid": 1, "retval": -1},
        )
    ])
    assert parsed["events"][0]["severity"] == 9.0
    assert parsed["events"][0]["details"]["retval"] == -1
    assert any("ptrace" in f.lower() for f in parsed["flags"])


def test_fe4_exit_sigkill_137_non_group_exit() -> None:
    parsed = map_ebpf_to_parsed_data([
        encode_event(
            TRACETREE_EVENT_EXIT,
            {"tgid": 43, "ts_ns": 10},
            {"exit_code": 137, "signal": 9, "is_group_exit": False},
        )
    ])
    d = parsed["events"][0]["details"]
    assert d["exit_code"] == 137
    assert d["signal"] == 9
    assert d["is_group_exit"] is False


def test_fe4_duplicate_fork_children_deduplicated() -> None:
    parsed = map_ebpf_to_parsed_data([
        encode_event(
            TRACETREE_EVENT_FORK,
            {"tgid": 44, "ts_ns": 10, "start_time_ns": 1},
            {"child_tgid": 45, "child_tid": 45, "child_start_time_ns": 2},
        ),
        encode_event(
            TRACETREE_EVENT_FORK,
            {"tgid": 44, "ts_ns": 20, "start_time_ns": 1},
            {"child_tgid": 45, "child_tid": 46, "child_start_time_ns": 2},
        ),
    ])
    assert parsed["processes"]["44"]["children"] == ["45"]


# =========================================================================== #
# FE5 Boundaries: Stream Resilience, Overflow & Framing
# =========================================================================== #


def test_fe5_lost_reason_codes_1_2_3_and_unknown() -> None:
    evts = [
        encode_event(TRACETREE_EVENT_LOST, {"tgid": 50, "ts_ns": 10}, {"lost_count": 1, "reason_code": 1}),
        encode_event(TRACETREE_EVENT_LOST, {"tgid": 50, "ts_ns": 20}, {"lost_count": 2, "reason_code": 2}),
        encode_event(TRACETREE_EVENT_LOST, {"tgid": 50, "ts_ns": 30}, {"lost_count": 3, "reason_code": 3}),
        encode_event(TRACETREE_EVENT_LOST, {"tgid": 50, "ts_ns": 40}, {"lost_count": 4, "reason_code": 99}),
    ]
    parsed = map_ebpf_to_parsed_data(evts)
    reasons = [e["details"]["reason_str"] for e in parsed["events"]]
    assert reasons == ["ringbuf_full", "mem_limit", "filter_drop", "code_99"]


def test_fe5_decode_stream_max_buffer_cap_drops_excess_noise() -> None:
    stats: Dict[str, Any] = {}
    valid = encode_event(TRACETREE_EVENT_EXIT, {"tgid": 51, "ts_ns": 10}, {"exit_code": 0})
    noise = b"\xaa" * 5000
    decoded = decode_stream([noise, valid], stats=stats, max_buffer_size=1024)
    assert stats["buffer_overflow_count"] >= 1
    assert stats["noise_bytes_skipped"] > 0
    assert len(decoded) == 1
    assert decoded[0]["tgid"] == 51


def test_fe5_trailing_truncated_record_reports_unconsumed_bytes(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    valid_exit = encode_event(TRACETREE_EVENT_EXIT, {"tgid": 52, "ts_ns": 10}, {"exit_code": 0})
    partial_tail = valid_exit[:40]
    scenario = {
        "framed": False,
        "events": [
            {"event_type": TRACETREE_EVENT_EXIT, "header": {"tgid": 52, "ts_ns": 10}, "payload": {"exit_code": 0}}
        ],
        "inject_corrupt_hex": partial_tail.hex(),
        "inject_corrupt_position": "after",
    }
    monkeypatch.setenv("TRACETREE_SHIM_SCENARIO", json.dumps(scenario))
    eng = EbpfEngine(cgroup_id=52, loader_path=shim_loader_path, check_platform=False, framed=False)
    parsed = eng.run(timeout=5.0)
    assert eng.stats["framing_mode"] == "raw"
    assert eng.stats["events_decoded"] == 1
    assert eng.stats["unconsumed_bytes"] == 40
    assert any("unconsumed trailing byte" in f for f in parsed["flags"])


def test_fe5_framed_trailing_truncated_record_reports_unconsumed_bytes(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    valid_exit = encode_event(TRACETREE_EVENT_EXIT, {"tgid": 52, "ts_ns": 10}, {"exit_code": 0})
    partial_framed_tail = build_trce_frame(valid_exit)[:40]
    scenario = {
        "events": [
            {"event_type": TRACETREE_EVENT_EXIT, "header": {"tgid": 52, "ts_ns": 10}, "payload": {"exit_code": 0}}
        ],
        "inject_corrupt_hex": partial_framed_tail.hex(),
        "inject_corrupt_position": "after",
    }
    monkeypatch.setenv("TRACETREE_SHIM_SCENARIO", json.dumps(scenario))
    eng = EbpfEngine(cgroup_id=52, loader_path=shim_loader_path, check_platform=False, framed=True)
    parsed = eng.run(timeout=5.0)
    assert eng.stats["framing_mode"] == "framed"
    assert eng.stats["events_decoded"] == 1
    assert eng.stats["unconsumed_bytes"] == 40
    assert eng.stats["corrupt_records_count"] >= 1
    assert any("unconsumed trailing byte" in f for f in parsed["flags"])


def test_fe5_trce_framed_and_raw_mode_shim_subprocess_pipe(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    scenario = {
        "events": [
            {
                "event_type": TRACETREE_EVENT_EXEC,
                "header": {"tgid": 56, "tid": 56, "ts_ns": 1000, "start_time_ns": 5, "comm": "sh"},
                "payload": {"filename": "/bin/sh", "argv": "/bin/sh -c true", "retval": 0},
            },
            {
                "event_type": TRACETREE_EVENT_EXIT,
                "header": {"tgid": 56, "tid": 56, "ts_ns": 2000, "start_time_ns": 5, "comm": "sh"},
                "payload": {"exit_code": 0, "signal": 0, "is_group_exit": True},
            },
        ]
    }
    monkeypatch.setenv("TRACETREE_SHIM_SCENARIO", json.dumps(scenario))

    # Default loader_shim.py emits TRCE+CRC32 framed packets (auto-detected and explicit framed=True)
    eng_auto = EbpfEngine(cgroup_id=56, loader_path=shim_loader_path, check_platform=False)
    parsed_auto = eng_auto.run(timeout=5.0)
    assert eng_auto.stats["framing_mode"] == "framed"
    assert eng_auto.stats["events_decoded"] == 2
    assert eng_auto.stats["corrupt_records_count"] == 0
    assert parsed_auto["event_count"] == 2

    eng_framed = EbpfEngine(cgroup_id=56, loader_path=shim_loader_path, check_platform=False, framed=True)
    parsed_framed = eng_framed.run(timeout=5.0)
    assert eng_framed.stats["framing_mode"] == "framed"
    assert eng_framed.stats["events_decoded"] == 2
    assert eng_framed.stats["corrupt_records_count"] == 0
    assert parsed_framed["event_count"] == 2

    # Explicit framed=False passes --raw to loader_shim.py, emitting raw V1 records
    eng_raw = EbpfEngine(cgroup_id=56, loader_path=shim_loader_path, check_platform=False, framed=False)
    parsed_raw = eng_raw.run(timeout=5.0)
    assert eng_raw.stats["framing_mode"] == "raw"
    assert eng_raw.stats["events_decoded"] == 2
    assert eng_raw.stats["corrupt_records_count"] == 0
    assert parsed_raw["event_count"] == 2


def test_fe5_corrupt_header_and_bad_size_resync_via_shim(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    bad_hdr = bytearray(ctypes.sizeof(EventHeader))
    struct.pack_into("<IHH", bad_hdr, 0, 1, TRACETREE_EVENT_EXEC, 999)  # bad size
    scenario = {
        "events": [
            {"event_type": TRACETREE_EVENT_EXIT, "header": {"tgid": 53, "ts_ns": 100}, "payload": {"exit_code": 0}}
        ],
        "inject_corrupt_hex": (b"\x02\x00\x00\x00" + bytes(bad_hdr)).hex(),
        "inject_corrupt_position": "before",
    }
    monkeypatch.setenv("TRACETREE_SHIM_SCENARIO", json.dumps(scenario))
    eng = EbpfEngine(cgroup_id=53, loader_path=shim_loader_path, check_platform=False)
    parsed = eng.run(timeout=5.0)
    assert eng.stats["events_decoded"] == 1
    assert eng.stats["resync_count"] >= 1
    assert eng.stats["corrupt_records_count"] >= 1
    assert any("stream framing warning" in f for f in parsed["flags"])


def test_fe5_trce_crc32_bitflip_and_resync_m2_aware() -> None:
    rec1 = encode_event(TRACETREE_EVENT_EXIT, {"tgid": 54, "ts_ns": 10}, {"exit_code": 0})
    rec2 = encode_event(TRACETREE_EVENT_EXIT, {"tgid": 55, "ts_ns": 20}, {"exit_code": 1})
    framed1 = bytearray(build_trce_frame(rec1))
    framed2 = build_trce_frame(rec2)
    # Flip 1 bit inside payload of framed1
    framed1[-10] ^= 0x01
    stats: Dict[str, Any] = {}
    decoded = decode_stream([bytes(framed1) + framed2], stats=stats)
    if supports_trce_framing():
        assert len(decoded) == 1
        assert decoded[0]["tgid"] == 55
        assert stats["corrupt_records_count"] >= 1
    else:
        # Pre-M2 raw-V1 decoder treats TRCE prefix as noise and must still report corruption
        assert stats["corrupt_records_count"] >= 1


# =========================================================================== #
# FE6 Boundaries: Cgroup Scoping, Loader Control & Zero-Leak
# =========================================================================== #


def test_fe6_negative_cgroup_id_rejected_by_engine_and_shim(shim_loader_path: str) -> None:
    with pytest.raises(ValueError, match="non-negative"):
        EbpfEngine(cgroup_id=-1, loader_path=shim_loader_path, check_platform=False)

    proc = subprocess.run(
        [shim_loader_path, "--cgroup-id", "-5"],
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert proc.returncode == 1


def test_fe6_loader_attach_timeout_raises_ebpf_loader_error(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    monkeypatch.setenv("TRACETREE_SHIM_SCENARIO", json.dumps({"skip_attach": True}))
    eng = EbpfEngine(
        cgroup_id=60,
        loader_path=shim_loader_path,
        check_platform=False,
        attach_timeout=0.25,
    )
    with pytest.raises(EbpfLoaderError, match="timed out"):
        eng.start()


def test_fe6_loader_premature_exit_raises_ebpf_loader_error(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    monkeypatch.setenv(
        "TRACETREE_SHIM_SCENARIO",
        json.dumps({"exit_code_before_attach": 2, "stderr_before_exit": "bpf load failed\n"}),
    )
    eng = EbpfEngine(
        cgroup_id=61,
        loader_path=shim_loader_path,
        check_platform=False,
        attach_timeout=2.0,
    )
    with pytest.raises(EbpfLoaderError, match="exited prematurely"):
        eng.start()


def test_fe6_sigterm_ignoring_loader_killed_by_sigkill_fallback(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    monkeypatch.setenv(
        "TRACETREE_SHIM_SCENARIO",
        json.dumps({"ignore_sigterm": True, "stay_alive_s": 30.0}),
    )
    eng = EbpfEngine(
        cgroup_id=62,
        loader_path=shim_loader_path,
        check_platform=False,
        attach_timeout=2.0,
    )
    eng.start()
    rc = eng.stop(timeout=0.2)
    assert rc != 0
    assert eng.proc is not None and eng.proc.poll() is not None


def test_fe6_bounded_stderr_buffer_caps_128kb_flood(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    buf = BoundedStderrBuffer(head_limit=64, tail_limit=64)
    buf.write(b"A" * 100 + b"B" * 100)
    rendered = buf.getvalue_str()
    assert "bytes omitted" in rendered

    monkeypatch.setenv(
        "TRACETREE_SHIM_SCENARIO",
        json.dumps({"stderr_flood_bytes": 180_000, "events": []}),
    )
    eng = EbpfEngine(cgroup_id=63, loader_path=shim_loader_path, check_platform=False)
    eng.run(timeout=5.0)
    assert "bytes omitted" in eng.stats["loader_stderr"]
    assert eng.stats["loader_exit_code"] == 0


# =========================================================================== #
# FE7 Boundaries: CLI Errors, Leak Detection & Empty Inputs
# =========================================================================== #


def test_fe7_cli_analyze_invalid_engine_exits_1(isolated_env: Dict[str, Any]) -> None:
    proc = run_cli_subprocess(
        ["analyze", "dummy.sh", "--engine", "invalid_engine"],
        env=isolated_env["env"],
        cwd=isolated_env["work_dir"],
    )
    assert proc.returncode == 1
    assert "Invalid engine" in proc.stdout + proc.stderr


def test_fe7_cli_analyze_missing_loader_exits_1_with_strace_suggestion(
    isolated_env: Dict[str, Any],
) -> None:
    proc = run_cli_subprocess(
        ["analyze", "dummy.sh", "--engine", "ebpf", "--loader-path", "/nonexistent/tracetree-loader"],
        env=isolated_env["env"],
        cwd=isolated_env["work_dir"],
    )
    assert proc.returncode == 1
    combined = proc.stdout + proc.stderr
    assert "eBPF Unavailable" in combined
    assert "Suggest using --engine=strace" in combined


def test_fe7_cli_check_invalid_engine_exits_1(isolated_env: Dict[str, Any]) -> None:
    proc = run_cli_subprocess(
        ["check", "dummy.sh", "--engine", "bogus"],
        env=isolated_env["env"],
        cwd=isolated_env["work_dir"],
    )
    assert proc.returncode == 1
    assert "Invalid engine" in proc.stdout + proc.stderr


def test_fe7_bpftool_leak_helper_detects_simulated_leaks(tmp_path: Path) -> None:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    bpftool_script = fake_bin / "bpftool"
    bpftool_script.write_text(
        '#!/bin/sh\necho \'[{"id": 99, "type": "tracepoint", "name": "tracepoint_sys_enter_execve"}]\'\n',
        encoding="utf-8",
    )
    os.chmod(bpftool_script, 0o755)
    docker_script = fake_bin / "docker"
    docker_script.write_text("#!/bin/sh\necho 'abc123 cascade-sandbox Up'\n", encoding="utf-8")
    os.chmod(docker_script, 0o755)
    gate_dir = tmp_path / "tracetree_gate_leaked"
    gate_dir.mkdir()

    report = check_bpftool_zero_leaks(
        bpftool_bin=str(bpftool_script),
        docker_bin=str(docker_script),
        temp_root=str(tmp_path),
    )
    assert report["clean"] is False
    assert report["prog_tracepoint_count"] == 1
    assert report["link_tracepoint_count"] == 1
    assert len(report["leftover_containers"]) == 1
    assert len(report["leftover_gate_dirs"]) == 1


def test_fe7_bpftool_missing_on_linux_reports_not_clean_and_uses_sbin_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    monkeypatch.setattr(os.path, "isfile", lambda _p: False)
    monkeypatch.setattr(os, "access", lambda _p, _m: False)

    report = check_bpftool_zero_leaks(temp_root=str(tmp_path))
    assert report["bpftool_available"] is False
    assert report["clean"] is False
    assert any("bpftool binary not found on Linux" in err for err in report["errors"])

    monkeypatch.setattr(os.path, "isfile", lambda p: p == "/usr/sbin/bpftool")
    monkeypatch.setattr(os, "access", lambda p, _m: p == "/usr/sbin/bpftool")
    assert _find_bpftool_binary(None) == "/usr/sbin/bpftool"


def test_fe7_empty_stream_graph_and_ml_verdict_safe() -> None:
    clear_model_cache()
    try:
        parsed = map_ebpf_to_parsed_data([])
        assert parsed["event_count"] == 0
        assert parsed["has_timestamps"] is False
        graph = build_cascade_graph(parsed)
        assert graph["stats"]["node_count"] == 0
        verdict = detect_anomaly(graph, parsed)
        assert verdict.is_malicious is False
    finally:
        clear_model_cache()
