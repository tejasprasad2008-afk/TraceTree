"""
Tier 1 Feature Tests (FE1..FE7): >= 5 isolated happy-path opaque-box tests per feature.

Exercises real `EbpfEngine` subprocess pipes via `loader_shim.py`, `decode_stream()`,
`map_ebpf_to_parsed_data()`, `build_cascade_graph()`, `detect_anomaly()`,
`build_behavior_receipt()`, `generate_sarif_report()`, and `cli.py` subprocesses.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
from pathlib import Path
from typing import Any, Dict, List

import pytest

from graph.builder import build_cascade_graph
from ml.detector import clear_model_cache, detect_anomaly
from monitor.ebpf_engine import EbpfEngine, check_ebpf_availability, decode_stream
from monitor.ebpf_schema import (
    TRACETREE_ADDR_LOOPBACK,
    TRACETREE_ADDR_PRIVATE,
    TRACETREE_ADDR_PUBLIC,
    TRACETREE_ADDR_UNIX,
    TRACETREE_EVENT_CONNECT,
    TRACETREE_EVENT_EXEC,
    TRACETREE_EVENT_EXIT,
    TRACETREE_EVENT_FORK,
    TRACETREE_EVENT_LOST,
    TRACETREE_EVENT_OPENAT,
    TRACETREE_EVENT_PTRACE,
    TRACETREE_FLAG_TRUNCATED,
    TRACETREE_LOST_RESERVE_FAIL,
    encode_event,
    map_ebpf_to_parsed_data,
)
from monitor.sarif import generate_sarif_report
from orchestrator.ai_mesh import build_behavior_receipt
from tests.e2e.conftest import (
    check_bpftool_zero_leaks,
    run_cli_subprocess,
)
from tests.e2e.parity import DOCUMENTED_DELTAS, compare_strace_vs_ebpf

pytestmark = pytest.mark.e2e


def _run_shim_engine(
    monkeypatch: pytest.MonkeyPatch,
    shim_loader_path: str,
    events: List[Dict[str, Any]],
    cgroup_id: int = 424242,
    extra_scenario: Dict[str, Any] | None = None,
) -> tuple[EbpfEngine, Dict[str, Any]]:
    scenario: Dict[str, Any] = {"events": events}
    if extra_scenario:
        scenario.update(extra_scenario)
    monkeypatch.setenv("TRACETREE_SHIM_SCENARIO", json.dumps(scenario))
    eng = EbpfEngine(
        cgroup_id=cgroup_id,
        loader_path=shim_loader_path,
        timeout=10.0,
        check_platform=False,
    )
    parsed = eng.run(timeout=10.0)
    return eng, parsed


# =========================================================================== #
# FE1: Process Execution (execve, argv, filename, truncation)
# =========================================================================== #


def test_fe1_benign_exec_via_shim_subprocess(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 1001, "tid": 1001, "ts_ns": 1_000_000, "start_time_ns": 10, "comm": "echo"},
            "payload": {"filename": "/bin/sh", "argv": "/bin/sh -c echo ok", "retval": 0},
        }
    ]
    eng, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    assert eng.stats["events_decoded"] == 1
    assert eng.stats["loader_exit_code"] == 0
    assert parsed["processes"]["1001"]["command"] == "sh"
    assert parsed["events"][0]["severity"] == 0.0
    assert parsed["flags"] == []


def test_fe1_unexpected_binary_exec_raises_severity_and_flag(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 1002, "tid": 1002, "ts_ns": 1_000_000, "start_time_ns": 20, "comm": "dropper"},
            "payload": {"filename": "/tmp/payload.bin", "argv": "/tmp/payload.bin --silent", "retval": 0},
        }
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    assert parsed["events"][0]["severity"] == 7.0
    assert any("/tmp/payload.bin" in f for f in parsed["flags"])
    assert parsed["processes"]["1002"]["command"] == "payload.bin"


def test_fe1_exec_preserves_multi_arg_argv_in_details(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    argv_str = "/usr/bin/python3 -m http.server 8080 --bind 127.0.0.1"
    events = [
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 1003, "tid": 1003, "ts_ns": 2_000_000, "start_time_ns": 30, "comm": "python3"},
            "payload": {"filename": "/usr/bin/python3", "argv": argv_str, "retval": 0},
        }
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    assert parsed["events"][0]["details"]["argv"] == argv_str
    assert parsed["events"][0]["target"] == "/usr/bin/python3"


def test_fe1_exec_truncated_flag_decoded_cleanly(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {
                "tgid": 1004,
                "tid": 1004,
                "ts_ns": 3_000_000,
                "start_time_ns": 40,
                "flags": TRACETREE_FLAG_TRUNCATED,
                "comm": "echo",
            },
            "payload": {"filename": "/bin/echo", "argv": "A" * 511, "retval": 0},
        }
    ]
    eng, _ = _run_shim_engine(monkeypatch, shim_loader_path, events)
    assert eng.raw_events[0]["is_truncated"] is True
    assert len(eng.raw_events[0]["argv"]) == 511


def test_fe1_failed_exec_negative_retval_not_flagged(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 1005, "tid": 1005, "ts_ns": 4_000_000, "start_time_ns": 50, "comm": "sh"},
            "payload": {"filename": "/nonexistent/tool", "argv": "/nonexistent/tool", "retval": -2},
        }
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    assert parsed["events"][0]["severity"] == 0.0
    assert parsed["events"][0]["details"]["retval"] == -2
    assert parsed["flags"] == []


# =========================================================================== #
# FE2: File Access (openat, dfd, sensitive/benign, relative paths)
# =========================================================================== #


def test_fe2_benign_openat_zero_severity(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 1101, "tid": 1101, "ts_ns": 1000, "start_time_ns": 1, "comm": "cat"},
            "payload": {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        },
        {
            "event_type": TRACETREE_EVENT_OPENAT,
            "header": {"tgid": 1101, "tid": 1101, "ts_ns": 2000, "start_time_ns": 1, "comm": "cat"},
            "payload": {"dfd": -100, "path": "/tmp/benign_output.log", "flags": 0, "mode": 0},
        },
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    open_evt = [e for e in parsed["events"] if e["type"] == "openat"][0]
    assert open_evt["severity"] == 0.0
    assert open_evt["details"]["sensitive"] is False
    assert "/tmp/benign_output.log" in parsed["processes"]["1101"]["files"]


def test_fe2_sensitive_openat_etc_shadow_flagged(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 1102, "tid": 1102, "ts_ns": 1000, "start_time_ns": 2, "comm": "cat"},
            "payload": {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        },
        {
            "event_type": TRACETREE_EVENT_OPENAT,
            "header": {"tgid": 1102, "tid": 1102, "ts_ns": 2000, "start_time_ns": 2, "comm": "cat"},
            "payload": {"dfd": -100, "path": "/etc/shadow", "flags": 0, "mode": 0},
        },
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    open_evt = [e for e in parsed["events"] if e["type"] == "openat"][0]
    assert open_evt["severity"] == 8.0
    assert open_evt["details"]["sensitive"] is True
    assert any("/etc/shadow" in f for f in parsed["flags"])


def test_fe2_sensitive_aws_credentials_and_dotenv_detected(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 1103, "tid": 1103, "ts_ns": 1000, "start_time_ns": 3, "comm": "python3"},
            "payload": {"filename": "/usr/bin/python3", "argv": "python3", "retval": 0},
        },
        {
            "event_type": TRACETREE_EVENT_OPENAT,
            "header": {"tgid": 1103, "tid": 1103, "ts_ns": 2000, "start_time_ns": 3, "comm": "python3"},
            "payload": {"dfd": -100, "path": "/root/.aws/credentials", "flags": 0, "mode": 0},
        },
        {
            "event_type": TRACETREE_EVENT_OPENAT,
            "header": {"tgid": 1103, "tid": 1103, "ts_ns": 3000, "start_time_ns": 3, "comm": "python3"},
            "payload": {"dfd": -100, "path": "/app/.env", "flags": 0, "mode": 0},
        },
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    assert parsed["total_severity_score"] == 16.0
    assert len(parsed["flags"]) == 2


def test_fe2_non_at_fdcwd_relative_openat_marked_unresolved(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 1104, "tid": 1104, "ts_ns": 1000, "start_time_ns": 4, "comm": "sh"},
            "payload": {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        },
        {
            "event_type": TRACETREE_EVENT_OPENAT,
            "header": {"tgid": 1104, "tid": 1104, "ts_ns": 2000, "start_time_ns": 4, "comm": "sh"},
            "payload": {"dfd": 5, "path": "subdir/config.yml", "flags": 0, "mode": 0},
        },
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    open_evt = [e for e in parsed["events"] if e["type"] == "openat"][0]
    assert open_evt["details"]["relative_unresolved"] is True
    assert open_evt["severity"] == 0.0
    graph = build_cascade_graph(parsed)
    rel_nodes = [n for n in graph["nodes"] if n["data"]["type"] == "relative_unresolved"]
    assert len(rel_nodes) == 1
    assert "fd5" in rel_nodes[0]["data"]["id"]


def test_fe2_openat_sys_enter_attempt_semantics_and_file_node(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 1105, "tid": 1105, "ts_ns": 1000, "start_time_ns": 5, "comm": "sh"},
            "payload": {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        },
        {
            "event_type": TRACETREE_EVENT_OPENAT,
            "header": {"tgid": 1105, "tid": 1105, "ts_ns": 2000, "start_time_ns": 5, "comm": "sh"},
            "payload": {"dfd": -100, "path": "/etc/passwd", "flags": 0, "mode": 0, "retval": 0},
        },
    ]
    eng, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    open_evt = [e for e in parsed["events"] if e["type"] == "openat"][0]
    assert open_evt["details"]["retval"] is None
    assert open_evt["details"]["attempt"] is True
    graph = eng.get_graph_data()
    assert graph["stats"]["sensitive_file_count"] == 1


# =========================================================================== #
# FE3: Network Connections (connect, IPv4/IPv6/Unix, cloud metadata, ports)
# =========================================================================== #


def test_fe3_ipv4_loopback_connect(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_CONNECT,
            "header": {"tgid": 1201, "tid": 1201, "ts_ns": 1000, "start_time_ns": 1, "comm": "curl"},
            "payload": {
                "family": socket.AF_INET,
                "port": 18080,
                "addr_class": TRACETREE_ADDR_LOOPBACK,
                "addr_bytes": list(socket.inet_aton("127.0.0.1")) + [0] * 12,
            },
        }
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    assert "127.0.0.1:18080" in parsed["network_destinations"]
    evt = parsed["events"][0]
    assert evt["details"]["category"] == "loopback"
    assert evt["details"]["attempt"] is True
    assert evt["details"]["retval"] is None


def test_fe3_ipv4_private_rfc1918_connect(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_CONNECT,
            "header": {"tgid": 1202, "tid": 1202, "ts_ns": 1000, "start_time_ns": 2, "comm": "nc"},
            "payload": {
                "family": socket.AF_INET,
                "port": 8443,
                "addr_class": TRACETREE_ADDR_PRIVATE,
                "addr_bytes": list(socket.inet_aton("10.10.0.5")) + [0] * 12,
            },
        }
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    assert parsed["events"][0]["details"]["category"] == "private"
    assert "10.10.0.5:8443" in parsed["network_destinations"]


def test_fe3_cloud_metadata_connect_severity_10(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_CONNECT,
            "header": {"tgid": 1203, "tid": 1203, "ts_ns": 1000, "start_time_ns": 3, "comm": "curl"},
            "payload": {
                "family": socket.AF_INET,
                "port": 80,
                "addr_class": TRACETREE_ADDR_PRIVATE,
                "addr_bytes": list(socket.inet_aton("169.254.169.254")) + [0] * 12,
            },
        }
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    evt = parsed["events"][0]
    assert evt["severity"] == 10.0
    assert evt["is_cloud_metadata"] is True
    assert evt["details"]["category"] == "cloud_metadata"
    assert any("Cloud metadata" in f for f in parsed["flags"])


def test_fe3_public_suspicious_port_4444_connect(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_CONNECT,
            "header": {"tgid": 1204, "tid": 1204, "ts_ns": 1000, "start_time_ns": 4, "comm": "sh"},
            "payload": {
                "family": socket.AF_INET,
                "port": 4444,
                "addr_class": TRACETREE_ADDR_PUBLIC,
                "addr_bytes": list(socket.inet_aton("203.0.113.10")) + [0] * 12,
            },
        }
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    evt = parsed["events"][0]
    assert evt["severity"] == 9.0
    assert evt["details"]["category"] == "public"
    assert any("suspicious port: 4444" in f for f in parsed["flags"])


def test_fe3_unix_and_ipv6_loopback_connect(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    ipv6_lo = list(socket.inet_pton(socket.AF_INET6, "::1"))
    events = [
        {
            "event_type": TRACETREE_EVENT_CONNECT,
            "header": {"tgid": 1205, "tid": 1205, "ts_ns": 1000, "start_time_ns": 5, "comm": "docker"},
            "payload": {
                "family": 1,  # AF_UNIX
                "port": 0,
                "addr_class": TRACETREE_ADDR_UNIX,
                "unix_path": "/var/run/docker.sock",
            },
        },
        {
            "event_type": TRACETREE_EVENT_CONNECT,
            "header": {"tgid": 1205, "tid": 1205, "ts_ns": 2000, "start_time_ns": 5, "comm": "curl"},
            "payload": {
                "family": 10,  # Linux AF_INET6
                "port": 9000,
                "addr_class": TRACETREE_ADDR_LOOPBACK,
                "addr_bytes": ipv6_lo,
            },
        },
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    assert "/var/run/docker.sock" in parsed["network_destinations"]
    assert "[::1]:9000" in parsed["network_destinations"]
    assert parsed["events"][0]["details"]["category"] == "unix"


# =========================================================================== #
# FE4: Process Lineage & Tracing (fork, exit, ptrace, PID reuse)
# =========================================================================== #


def test_fe4_fork_creates_parent_map_and_graph_clone_edge(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 1300, "tid": 1300, "ts_ns": 1000, "start_time_ns": 10, "comm": "sh"},
            "payload": {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        },
        {
            "event_type": TRACETREE_EVENT_FORK,
            "header": {"tgid": 1300, "tid": 1300, "ts_ns": 2000, "start_time_ns": 10, "comm": "sh"},
            "payload": {"child_tgid": 1301, "child_tid": 1301, "child_start_time_ns": 20},
        },
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 1301, "tid": 1301, "ts_ns": 3000, "start_time_ns": 20, "comm": "echo"},
            "payload": {"filename": "/bin/echo", "argv": "/bin/echo hi", "retval": 0},
        },
    ]
    eng, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    assert parsed["parent_map"]["1301"] == "1300"
    assert "1301" in parsed["processes"]["1300"]["children"]
    assert parsed["processes"]["1301"]["command"] == "echo"
    graph = eng.get_graph_data()
    clone_edges = [
        e for e in graph["edges"]
        if e["data"]["source"] == "1300" and e["data"]["target"] == "1301" and e["data"]["label"] == "clone"
    ]
    assert len(clone_edges) == 1


def test_fe4_exit_records_code_and_signal(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 1310, "tid": 1310, "ts_ns": 1000, "start_time_ns": 10, "comm": "sh"},
            "payload": {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        },
        {
            "event_type": TRACETREE_EVENT_EXIT,
            "header": {"tgid": 1310, "tid": 1310, "ts_ns": 2000, "start_time_ns": 10, "comm": "sh"},
            "payload": {"exit_code": 0, "signal": 0, "is_group_exit": True},
        },
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    exit_evt = [e for e in parsed["events"] if e["type"] == "exit"][0]
    assert exit_evt["details"]["exit_code"] == 0
    assert exit_evt["details"]["is_group_exit"] is True
    assert exit_evt["severity"] == 0.0


def test_fe4_ptrace_flagged_severity_9(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_PTRACE,
            "header": {"tgid": 1320, "tid": 1320, "ts_ns": 1000, "start_time_ns": 10, "comm": "inj"},
            "payload": {"request": 16, "target_pid": 999, "addr": 0, "data": 0, "retval": 0},
        }
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    assert parsed["events"][0]["severity"] == 9.0
    assert any("ptrace" in f.lower() for f in parsed["flags"])


def test_fe4_pid_reuse_disambiguates_composite_key(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 2000, "tid": 2000, "ts_ns": 1000, "start_time_ns": 111, "comm": "sh"},
            "payload": {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        },
        {
            "event_type": TRACETREE_EVENT_EXIT,
            "header": {"tgid": 2000, "tid": 2000, "ts_ns": 2000, "start_time_ns": 111, "comm": "sh"},
            "payload": {"exit_code": 0, "signal": 0, "is_group_exit": True},
        },
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 2000, "tid": 2000, "ts_ns": 3000, "start_time_ns": 222, "comm": "python3"},
            "payload": {"filename": "/usr/bin/python3", "argv": "python3", "retval": 0},
        },
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    assert "2000" in parsed["processes"]
    assert "2000#222" in parsed["processes"]
    assert parsed["processes"]["2000"]["command"] == "sh"
    assert parsed["processes"]["2000#222"]["command"] == "python3"


def test_fe4_fork_and_child_exec_lineage_chain(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_FORK,
            "header": {"tgid": 3000, "tid": 3000, "ts_ns": 1000, "start_time_ns": 10, "comm": "bash"},
            "payload": {"child_tgid": 3001, "child_tid": 3001, "child_start_time_ns": 20},
        },
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 3001, "tid": 3001, "ts_ns": 2000, "start_time_ns": 20, "comm": "evil"},
            "payload": {"filename": "/tmp/evil", "argv": "/tmp/evil", "retval": 0},
        },
        {
            "event_type": TRACETREE_EVENT_EXIT,
            "header": {"tgid": 3001, "tid": 3001, "ts_ns": 3000, "start_time_ns": 20, "comm": "evil"},
            "payload": {"exit_code": 0, "signal": 0, "is_group_exit": True},
        },
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    assert parsed["parent_map"]["3001"] == "3000"
    assert parsed["processes"]["3001"]["syscall_counts"] == {"execve": 1, "exit": 1}


# =========================================================================== #
# FE5: Stream Resilience, Overflow & Framing (LOST, gap, resync, early exit)
# =========================================================================== #


def test_fe5_chunked_stream_across_record_boundaries(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 4001, "tid": 4001, "ts_ns": 1000, "start_time_ns": 1, "comm": "sh"},
            "payload": {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        },
        {
            "event_type": TRACETREE_EVENT_OPENAT,
            "header": {"tgid": 4001, "tid": 4001, "ts_ns": 2000, "start_time_ns": 1, "comm": "sh"},
            "payload": {"dfd": -100, "path": "/tmp/chunk_ok", "flags": 0, "mode": 0},
        },
        {
            "event_type": TRACETREE_EVENT_EXIT,
            "header": {"tgid": 4001, "tid": 4001, "ts_ns": 3000, "start_time_ns": 1, "comm": "sh"},
            "payload": {"exit_code": 0, "signal": 0, "is_group_exit": True},
        },
    ]
    eng, parsed = _run_shim_engine(
        monkeypatch,
        shim_loader_path,
        events,
        extra_scenario={"chunk_size": 37},
    )
    assert eng.stats["events_decoded"] == 3
    assert eng.stats["corrupt_records_count"] == 0
    assert eng.stats["unconsumed_bytes"] == 0
    assert parsed["event_count"] == 3


def test_fe5_lost_event_produces_gap_node_and_telemetry_gap_edge(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 4010, "tid": 4010, "ts_ns": 1000, "start_time_ns": 1, "comm": "sh"},
            "payload": {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        },
        {
            "event_type": TRACETREE_EVENT_LOST,
            "header": {"tgid": 4010, "tid": 4010, "ts_ns": 2000, "start_time_ns": 1, "comm": "sh"},
            "payload": {
                "lost_count": 42,
                "window_start_ns": 1500,
                "window_end_ns": 2000,
                "reason_code": TRACETREE_LOST_RESERVE_FAIL,
            },
        },
    ]
    eng, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    gap_procs = [p for p in parsed["processes"].values() if p.get("type") == "gap"]
    assert len(gap_procs) == 1
    assert gap_procs[0]["severity"] == 5.0
    assert any("Telemetry loss detected" in f for f in parsed["flags"])
    graph = eng.get_graph_data()
    gap_edges = [e for e in graph["edges"] if e["data"]["label"] == "telemetry_gap"]
    assert len(gap_edges) == 1
    assert gap_edges[0]["data"]["severity"] == 5.0


def test_fe5_after_gap_unknown_origin_on_orphan_exit(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_LOST,
            "header": {"tgid": 4020, "tid": 4020, "ts_ns": 1000, "start_time_ns": 1, "comm": "sh"},
            "payload": {"lost_count": 10, "window_start_ns": 500, "window_end_ns": 1000, "reason_code": 1},
        },
        {
            "event_type": TRACETREE_EVENT_EXIT,
            "header": {"tgid": 4099, "tid": 4099, "ts_ns": 2000, "start_time_ns": 99, "comm": "orphan"},
            "payload": {"exit_code": 0, "signal": 0, "is_group_exit": True},
        },
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    assert "after_gap_unknown_origin" in parsed["flags"]
    exit_evt = [e for e in parsed["events"] if e["type"] == "exit"][0]
    assert "after_gap_unknown_origin" in exit_evt.get("signature_tags", [])


def test_fe5_after_gap_no_exec_on_post_gap_fork(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_LOST,
            "header": {"tgid": 4030, "tid": 4030, "ts_ns": 1000, "start_time_ns": 1, "comm": "sh"},
            "payload": {"lost_count": 5, "window_start_ns": 500, "window_end_ns": 1000, "reason_code": 1},
        },
        {
            "event_type": TRACETREE_EVENT_FORK,
            "header": {"tgid": 4030, "tid": 4030, "ts_ns": 2000, "start_time_ns": 1, "comm": "sh"},
            "payload": {"child_tgid": 4031, "child_tid": 4031, "child_start_time_ns": 2},
        },
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    assert "after_gap_no_exec" in parsed["flags"]
    assert "after_gap_no_exec" in parsed["processes"]["4031"].get("signature_tags", [])


def test_fe5_clean_sigterm_stop_on_long_lived_shim(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 4040, "tid": 4040, "ts_ns": 1000, "start_time_ns": 1, "comm": "sh"},
            "payload": {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        }
    ]
    monkeypatch.setenv(
        "TRACETREE_SHIM_SCENARIO",
        json.dumps({"events": events, "stay_alive_s": 10.0}),
    )
    eng = EbpfEngine(
        cgroup_id=777,
        loader_path=shim_loader_path,
        check_platform=False,
        attach_timeout=2.0,
    )
    eng.start()
    try:
        rc = eng.stop(timeout=2.0)
        assert rc == 0
        assert eng.stats["loader_exit_code"] == 0
    finally:
        if eng.proc and eng.proc.poll() is None:
            eng.proc.kill()


# =========================================================================== #
# FE6: Cgroup Scoping, Runtime Isolation & Zero-Leak
# =========================================================================== #


def test_fe6_attach_line_includes_passed_cgroup_id(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    eng, _ = _run_shim_engine(monkeypatch, shim_loader_path, [], cgroup_id=987654321)
    assert "[loader] Attached and monitoring cgroup 987654321." in eng.stats["loader_stderr"]


def test_fe6_cgroup_id_propagated_to_event_details(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {
                "tgid": 5001,
                "tid": 5001,
                "ts_ns": 1000,
                "start_time_ns": 1,
                "cgroup_id": 555666,
                "comm": "sh",
            },
            "payload": {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        }
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events, cgroup_id=555666)
    assert parsed["events"][0]["cgroup_id"] == 555666
    assert parsed["events"][0]["details"]["cgroup_id"] == 555666


def test_fe6_pre_exec_vs_post_exec_phase_attribution(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    events = [
        {
            "event_type": TRACETREE_EVENT_OPENAT,
            "header": {"tgid": 5002, "tid": 5002, "ts_ns": 1000, "start_time_ns": 10, "comm": "runc:[2:INIT]"},
            "payload": {"dfd": -100, "path": "/etc/ld.so.cache", "flags": 0, "mode": 0},
        },
        {
            "event_type": TRACETREE_EVENT_EXEC,
            "header": {"tgid": 5002, "tid": 5002, "ts_ns": 2000, "start_time_ns": 10, "comm": "sh"},
            "payload": {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        },
        {
            "event_type": TRACETREE_EVENT_OPENAT,
            "header": {"tgid": 5002, "tid": 5002, "ts_ns": 3000, "start_time_ns": 10, "comm": "sh"},
            "payload": {"dfd": -100, "path": "/tmp/work.txt", "flags": 0, "mode": 0},
        },
    ]
    _, parsed = _run_shim_engine(monkeypatch, shim_loader_path, events)
    phases = [e["phase"] for e in parsed["events"]]
    assert phases == ["pre_exec", "post_exec", "post_exec"]


def test_fe6_bpftool_zero_leak_helper_reports_clean_on_empty_dir(tmp_path: Path) -> None:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    bpftool_script = fake_bin / "bpftool"
    bpftool_script.write_text("#!/bin/sh\necho '[]'\n", encoding="utf-8")
    os.chmod(bpftool_script, 0o755)
    docker_script = fake_bin / "docker"
    docker_script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(docker_script, 0o755)

    report = check_bpftool_zero_leaks(
        bpftool_bin=str(bpftool_script),
        docker_bin=str(docker_script),
        temp_root=str(tmp_path),
    )
    assert report["clean"] is True
    assert report["prog_tracepoint_count"] == 0
    assert report["link_tracepoint_count"] == 0


def test_fe6_check_ebpf_availability_accepts_shim_when_platform_bypassed(
    shim_loader_path: str,
) -> None:
    check_ebpf_availability(loader_path=shim_loader_path, enforce_platform=False)


# =========================================================================== #
# FE7: CLI, Graph, ML, Reporting & strace Parity
# =========================================================================== #


def test_fe7_cli_analyze_help_exposes_engine_and_loader_path(
    isolated_env: Dict[str, Any],
) -> None:
    proc = run_cli_subprocess(
        ["analyze", "--help"],
        env=isolated_env["env"],
        cwd=isolated_env["work_dir"],
    )
    assert proc.returncode == 0
    assert "--engine" in proc.stdout
    assert "--loader-path" in proc.stdout


def test_fe7_cli_check_help_exposes_engine(isolated_env: Dict[str, Any]) -> None:
    proc = run_cli_subprocess(
        ["check", "--help"],
        env=isolated_env["env"],
        cwd=isolated_env["work_dir"],
    )
    assert proc.returncode == 0
    assert "--engine" in proc.stdout


def test_fe7_build_cascade_graph_cytoscape_and_stats_contract() -> None:
    raw = [
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 6001, "tid": 6001, "ts_ns": 1000, "start_time_ns": 1, "comm": "sh"},
            {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 6001, "tid": 6001, "ts_ns": 2000, "start_time_ns": 1, "comm": "sh"},
            {"dfd": -100, "path": "/etc/passwd", "flags": 0, "mode": 0},
        ),
    ]
    parsed = map_ebpf_to_parsed_data(raw)
    graph = build_cascade_graph(parsed)
    assert {"nodes", "edges", "stats", "raw_graph"}.issubset(graph.keys())
    assert graph["stats"]["sensitive_file_count"] == 1
    assert graph["stats"]["file_read_count"] == 1
    assert graph["stats"]["total_severity"] >= 8.0


def test_fe7_detect_anomaly_distinguishes_benign_vs_malicious() -> None:
    clear_model_cache()
    try:
        benign_parsed = map_ebpf_to_parsed_data([
            encode_event(
                TRACETREE_EVENT_EXEC,
                {"tgid": 6010, "tid": 6010, "ts_ns": 1000, "start_time_ns": 1, "comm": "echo"},
                {"filename": "/bin/sh", "argv": "/bin/sh -c echo ok", "retval": 0},
            ),
            encode_event(
                TRACETREE_EVENT_EXIT,
                {"tgid": 6010, "tid": 6010, "ts_ns": 2000, "start_time_ns": 1, "comm": "echo"},
                {"exit_code": 0, "signal": 0, "is_group_exit": True},
            ),
        ])
        benign_graph = build_cascade_graph(benign_parsed)
        benign_verdict = detect_anomaly(benign_graph, benign_parsed)
        assert benign_verdict.is_malicious is False

        mal_parsed = map_ebpf_to_parsed_data([
            encode_event(
                TRACETREE_EVENT_EXEC,
                {"tgid": 6011, "tid": 6011, "ts_ns": 1000, "start_time_ns": 2, "comm": "drop"},
                {"filename": "/tmp/dropper", "argv": "/tmp/dropper", "retval": 0},
            ),
            encode_event(
                TRACETREE_EVENT_OPENAT,
                {"tgid": 6011, "tid": 6011, "ts_ns": 2000, "start_time_ns": 2, "comm": "drop"},
                {"dfd": -100, "path": "/etc/shadow", "flags": 0, "mode": 0},
            ),
            encode_event(
                TRACETREE_EVENT_CONNECT,
                {"tgid": 6011, "tid": 6011, "ts_ns": 3000, "start_time_ns": 2, "comm": "drop"},
                {
                    "family": socket.AF_INET,
                    "port": 80,
                    "addr_class": TRACETREE_ADDR_PRIVATE,
                    "addr_bytes": socket.inet_aton("169.254.169.254") + b"\x00" * 12,
                },
            ),
            encode_event(
                TRACETREE_EVENT_PTRACE,
                {"tgid": 6011, "tid": 6011, "ts_ns": 4000, "start_time_ns": 2, "comm": "drop"},
                {"request": 16, "target_pid": 1, "retval": 0},
            ),
        ])
        mal_graph = build_cascade_graph(mal_parsed)
        mal_verdict = detect_anomaly(mal_graph, mal_parsed)
        assert mal_verdict.is_malicious is True
        assert mal_verdict.risk_score >= 50.0
    finally:
        clear_model_cache()


def test_fe7_sarif_report_2_1_0_generated_to_file(tmp_path: Path) -> None:
    parsed = map_ebpf_to_parsed_data([
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 6020, "tid": 6020, "ts_ns": 1000, "start_time_ns": 1, "comm": "drop"},
            {"filename": "/tmp/dropper", "argv": "/tmp/dropper", "retval": 0},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 6020, "tid": 6020, "ts_ns": 2000, "start_time_ns": 1, "comm": "drop"},
            {"dfd": -100, "path": "/etc/shadow", "flags": 0, "mode": 0},
        ),
    ])
    graph = build_cascade_graph(parsed)
    out_sarif = tmp_path / "out.sarif.json"
    sarif_text = generate_sarif_report(
        target="sample.sh",
        parsed_data=parsed,
        graph_data=graph,
        is_malicious=True,
        confidence=88.0,
        output_path=str(out_sarif),
    )
    assert out_sarif.is_file()
    sarif_obj = json.loads(sarif_text)
    assert sarif_obj["version"] == "2.1.0"
    assert len(sarif_obj["runs"]) == 1


def test_fe7_behavior_receipt_schema_v1(tmp_path: Path) -> None:
    clear_model_cache()
    try:
        log_file = tmp_path / "sample_ebpf.json"
        parsed = map_ebpf_to_parsed_data([
            encode_event(
                TRACETREE_EVENT_EXEC,
                {"tgid": 6030, "tid": 6030, "ts_ns": 1000, "start_time_ns": 1, "comm": "sh"},
                {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
            )
        ])
        log_file.write_text(json.dumps(parsed), encoding="utf-8")
        graph = build_cascade_graph(parsed)
        verdict = detect_anomaly(graph, parsed)
        receipt = build_behavior_receipt(
            target=str(tmp_path / "sample.sh"),
            target_type="shell",
            verdict=verdict,
            graph_data=graph,
            parsed_data=parsed,
            sig_matches=[],
            temp_patterns=[],
            yara_matches=[],
            log_path=str(log_file),
        )
        assert receipt["schema"] == "tracetree.behavior_receipt.v1"
        assert receipt["verdict"]["decision"] == "clean"
        assert receipt["observed_behavior"]["process_count"] >= 1
    finally:
        clear_model_cache()


def test_fe7_parity_comparator_calculates_recall_and_deltas() -> None:
    strace_parsed = {
        "processes": {"10": {"command": "sh"}},
        "parent_map": {},
        "events": [
            {"pid": "10", "type": "execve", "target": "/bin/echo", "severity": 0.0, "details": {}},
            {"pid": "10", "type": "openat", "target": "/etc/passwd", "severity": 8.0, "details": {"sensitive": True}},
        ],
        "flags": [],
        "network_destinations": [{"ip": "127.0.0.1", "port": "8080", "category": "suspicious"}],
        "total_severity_score": 8.0,
    }
    ebpf_parsed = map_ebpf_to_parsed_data([
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 20, "tid": 20, "ts_ns": 1000, "start_time_ns": 1, "comm": "echo"},
            {"filename": "/bin/echo", "argv": "/bin/echo hi", "retval": 0},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 20, "tid": 20, "ts_ns": 2000, "start_time_ns": 1, "comm": "echo"},
            {"dfd": -100, "path": "/etc/passwd", "flags": 0, "mode": 0},
        ),
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 20, "tid": 20, "ts_ns": 3000, "start_time_ns": 1, "comm": "echo"},
            {
                "family": socket.AF_INET,
                "port": 8080,
                "addr_class": TRACETREE_ADDR_LOOPBACK,
                "addr_bytes": socket.inet_aton("127.0.0.1") + b"\x00" * 12,
            },
        ),
    ])
    report = compare_strace_vs_ebpf(
        strace_parsed,
        ebpf_parsed,
        strace_verdict=(False, 10.0),
        ebpf_verdict=(False, 10.0),
    )
    assert report["verdict_match"] is True
    assert report["shared_sets"]["execve_binaries"]["recall_ebpf_over_strace"] == 1.0
    assert report["shared_sets"]["sensitive_paths"]["recall_ebpf_over_strace"] == 1.0
    assert report["shared_sets"]["connect_endpoints"]["recall_ebpf_over_strace"] == 1.0
    assert len(report["documented_deltas"]) == len(DOCUMENTED_DELTAS)
    assert "exit_group_classification" in [d["id"] for d in report["documented_deltas"]]
