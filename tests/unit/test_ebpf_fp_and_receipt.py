"""Regression tests for UNIX socket FP exemption, skops Tree allowlist, and eBPF receipt mode."""

from pathlib import Path
from types import SimpleNamespace

import pytest
import skops.io as sio
from sklearn.ensemble import RandomForestClassifier

from ml.detector import safe_load_model
from monitor.signatures import load_signatures, match_signatures
from monitor.timeline import detect_temporal_patterns
from monitor.utils import is_external_connect
from orchestrator.ai_mesh import build_behavior_receipt, render_terminal_receipt


def test_unix_socket_and_loopback_not_external_connect():
    unix_evt = {
        "type": "connect",
        "target": "/var/run/nscd/socket",
        "details": {"category": "unix", "family": 1, "addr_class_name": "unix"},
    }
    unix_strace_evt = {"type": "connect", "target": "/var/run/dbus/system_bus_socket", "details": {}}
    loopback_evt = {
        "type": "connect",
        "target": "127.0.0.1:8080",
        "details": {"category": "loopback", "family": 2, "addr_class_name": "loopback"},
    }
    public_evt = {
        "type": "connect",
        "target": "93.184.216.34:443",
        "details": {"category": "public", "family": 2, "addr_class_name": "public"},
    }

    assert is_external_connect(unix_evt) is False
    assert is_external_connect(unix_strace_evt) is False
    assert is_external_connect(loopback_evt) is False
    assert is_external_connect(public_evt) is True


def test_passwd_plus_nscd_unix_socket_does_not_trigger_credential_theft():
    """False-positive regression: id -> /etc/passwd + /var/run/nscd/socket must not fire credential theft."""
    parsed_benign = {
        "events": [
            {
                "type": "openat",
                "target": "/etc/passwd",
                "relative_ms": 10.0,
                "phase": "post_exec",
                "details": {"sensitive": True},
            },
            {
                "type": "connect",
                "target": "/var/run/nscd/socket",
                "relative_ms": 12.0,
                "phase": "post_exec",
                "details": {"category": "unix", "family": 1, "addr_class_name": "unix"},
            },
        ],
        "processes": {
            "100": {"command": "/usr/bin/id", "files": ["/etc/passwd"], "network": ["/var/run/nscd/socket"]}
        },
        "network_destinations": ["/var/run/nscd/socket"],
    }

    sigs = match_signatures(parsed_benign, load_signatures())
    temps = detect_temporal_patterns(parsed_benign)

    assert not any(s.get("name") == "credential_theft" for s in sigs)
    assert not any(t.get("pattern_name") == "credential_scan_then_exfil" for t in temps)


def test_passwd_plus_public_connect_still_triggers_credential_theft():
    """False-negative check: /etc/shadow + public IP connect must still fire credential theft."""
    parsed_malicious = {
        "events": [
            {
                "type": "openat",
                "target": "/etc/shadow",
                "relative_ms": 10.0,
                "phase": "post_exec",
                "details": {"sensitive": True},
            },
            {
                "type": "connect",
                "target": "93.184.216.34:443",
                "relative_ms": 12.0,
                "phase": "post_exec",
                "details": {"category": "public", "family": 2, "addr_class_name": "public"},
            },
        ],
        "processes": {
            "101": {"command": "/usr/bin/curl", "files": ["/etc/shadow"], "network": ["93.184.216.34:443"]}
        },
        "network_destinations": ["93.184.216.34:443"],
    }

    sigs = match_signatures(parsed_malicious, load_signatures())
    temps = detect_temporal_patterns(parsed_malicious)

    assert any(s.get("name") == "credential_theft" for s in sigs)
    assert any(t.get("pattern_name") == "credential_scan_then_exfil" for t in temps)


def test_skops_load_allows_random_forest_tree(tmp_path: Path):
    """RandomForestClassifier serialized with skops must load without Tree untrusted error."""
    clf = RandomForestClassifier(n_estimators=2, random_state=42)
    clf.fit([[0, 0], [1, 1]], [0, 1])
    model_path = tmp_path / "rf.skops"
    sio.dump(clf, model_path)

    loaded = safe_load_model(model_path)
    assert isinstance(loaded, RandomForestClassifier)


def test_behavior_receipt_ebpf_mode_and_rendering(tmp_path: Path):
    """Receipt must report docker-ebpf and ebpf_sha256 when engine='ebpf'."""
    log_file = tmp_path / "trace_ebpf.json"
    log_file.write_text("{}")
    verdict = SimpleNamespace(is_malicious=False, risk_score=0.0, reasons=[])

    receipt = build_behavior_receipt(
        target="test_benign.sh",
        target_type="shell",
        verdict=verdict,
        graph_data={"stats": {"node_count": 1}},
        parsed_data={"events": []},
        sig_matches=[],
        temp_patterns=[],
        yara_matches=[],
        log_path=str(log_file),
        engine="ebpf",
    )

    assert receipt["sandbox"]["mode"] == "docker-ebpf"
    assert receipt["artifacts"]["ebpf_log_sha256"].startswith("sha256:")
    assert receipt["artifacts"]["trace_log_sha256"].startswith("sha256:")

    rendered = render_terminal_receipt(receipt)
    assert "docker-ebpf" in rendered
    assert "ebpf_sha256:" in rendered
    assert "strace_sha256:" not in rendered


def test_runtime_loader_reads_do_not_trigger_rapid_file_enumeration():
    """Shared-library and locale loads during normal binary startup must not fire rapid_file_enumeration."""
    events = [
        {
            "type": "openat",
            "target": "/lib/aarch64-linux-gnu/libc.so.6",
            "relative_ms": float(i) * 0.1,
            "phase": "post_exec",
        }
        for i in range(60)
    ]
    temps = detect_temporal_patterns({"events": events})
    assert not any(t.get("pattern_name") == "rapid_file_enumeration" for t in temps)


def test_usr_merge_benign_binaries_and_external_conn_count():
    """usr-merge binaries are benign and unix sockets report external_network_conn_count == 0."""
    from graph.builder import build_cascade_graph
    from monitor.utils import BENIGN_BINARIES

    for b in ("/usr/bin/bash", "/usr/bin/ls", "/usr/sbin/ip", "/usr/bin/id"):
        assert b in BENIGN_BINARIES

    parsed = {
        "events": [
            {
                "type": "connect",
                "pid": "100",
                "target": "/var/run/nscd/socket",
                "phase": "post_exec",
                "severity": 0.0,
                "details": {"category": "unix", "risk_score": 0.0},
            }
        ],
        "processes": {"100": {"command": "/usr/bin/id", "files": [], "network": ["/var/run/nscd/socket"]}},
        "parent_map": {},
        "network_destinations": ["/var/run/nscd/socket"],
    }
    graph_data = build_cascade_graph(parsed)
    assert graph_data["stats"]["network_conn_count"] == 1
    assert graph_data["stats"]["external_network_conn_count"] == 0

    verdict = SimpleNamespace(is_malicious=False, risk_score=0.0, reasons=[])
    receipt = build_behavior_receipt(
        target="test_benign.sh",
        target_type="shell",
        verdict=verdict,
        graph_data=graph_data,
        parsed_data=parsed,
        sig_matches=[],
        temp_patterns=[],
        yara_matches=[],
        engine="ebpf",
    )
    assert receipt["observed_behavior"]["external_connect_count"] == 0


def test_burst_process_spawn_does_not_double_count_fork_and_execve():
    """4 fork+execve pairs (8 events total) must not trigger burst_process_spawn (threshold 5)."""
    events = []
    for i in range(4):
        events.append({"type": "fork", "target": f"child_pid={100 + i}", "relative_ms": float(i), "phase": "post_exec"})
        events.append({"type": "execve", "target": "/usr/bin/ls", "relative_ms": float(i) + 0.1, "phase": "post_exec"})
    temps = detect_temporal_patterns({"events": events})
    assert not any(t.get("pattern_name") == "burst_process_spawn" for t in temps)


def test_passwd_read_flagged_regardless_of_process_name():
    """id, cat and a binary named /tmp/bash each opening /etc/passwd read-only outside pre_exec must score 1.0.

    Keep a pre_exec case asserting the open is not scored.
    """
    from monitor.ebpf_schema import (
        TRACETREE_EVENT_EXEC,
        TRACETREE_EVENT_OPENAT,
        encode_event,
        map_ebpf_to_parsed_data,
    )

    # 1. id opening /etc/passwd outside pre_exec -> scores 1.0, not sensitive
    events_id = [
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 500, "start_time_ns": 1000, "comm": "id", "ts_ns": 1000},
            {"filename": "/usr/bin/id", "argv": "id"},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 500, "start_time_ns": 1000, "comm": "id", "ts_ns": 1100},
            {"dfd": -100, "path": "/etc/passwd", "flags_raw": 0},
        ),
    ]
    parsed_id = map_ebpf_to_parsed_data(events_id)
    open_id = [e for e in parsed_id["events"] if e["type"] == "openat"][0]
    assert open_id["severity"] == 1.0
    assert open_id["details"]["sensitive"] is False
    assert not any("/etc/passwd" in f for f in parsed_id["flags"])
    assert parsed_id["total_severity_score"] == 1.0

    # 2. cat opening /etc/passwd outside pre_exec -> scores 1.0, not sensitive
    events_cat = [
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 501, "start_time_ns": 2000, "comm": "cat", "ts_ns": 2000},
            {"filename": "/usr/bin/cat", "argv": "cat /etc/passwd"},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 501, "start_time_ns": 2000, "comm": "cat", "ts_ns": 2100},
            {"dfd": -100, "path": "/etc/passwd", "flags_raw": 0},
        ),
    ]
    parsed_cat = map_ebpf_to_parsed_data(events_cat)
    open_cat = [e for e in parsed_cat["events"] if e["type"] == "openat"][0]
    assert open_cat["severity"] == 1.0
    assert open_cat["details"]["sensitive"] is False
    assert not any("/etc/passwd" in f for f in parsed_cat["flags"])
    assert parsed_cat["total_severity_score"] == 1.0

    # 3. binary named /tmp/bash opening /etc/passwd outside pre_exec -> scores 1.0, not sensitive
    events_tmp_bash = [
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 502, "start_time_ns": 3000, "comm": "bash", "ts_ns": 3000},
            {"filename": "/tmp/bash", "argv": "/tmp/bash"},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 502, "start_time_ns": 3000, "comm": "bash", "ts_ns": 3100},
            {"dfd": -100, "path": "/etc/passwd", "flags_raw": 0},
        ),
    ]
    parsed_tmp_bash = map_ebpf_to_parsed_data(events_tmp_bash)
    open_tmp_bash = [e for e in parsed_tmp_bash["events"] if e["type"] == "openat"][0]
    assert open_tmp_bash["severity"] == 1.0
    assert open_tmp_bash["details"]["sensitive"] is False
    assert not any("/etc/passwd" in f for f in parsed_tmp_bash["flags"])
    # /tmp/bash itself is unexpected binary (7.0) + /etc/passwd (1.0) = 8.0 total
    assert parsed_tmp_bash["total_severity_score"] == 8.0

    # 4. pre_exec case: /etc/passwd open before EXEC is not scored (0.0)
    events_pre_exec = [
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 503, "start_time_ns": 4000, "comm": "runc:[2:INIT]", "ts_ns": 4000},
            {"dfd": -100, "path": "/etc/passwd", "flags_raw": 0},
        ),
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 503, "start_time_ns": 4000, "comm": "sh", "ts_ns": 4100},
            {"filename": "/bin/sh", "argv": "/bin/sh"},
        ),
    ]
    parsed_pre_exec = map_ebpf_to_parsed_data(events_pre_exec)
    open_pre_exec = [e for e in parsed_pre_exec["events"] if e["type"] == "openat"][0]
    assert open_pre_exec["phase"] == "pre_exec"
    assert open_pre_exec["severity"] == 0.0
    assert open_pre_exec["details"]["sensitive"] is False
    assert not any("/etc/passwd" in f for f in parsed_pre_exec["flags"])
    assert parsed_pre_exec["total_severity_score"] == 0.0
