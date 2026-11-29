"""
Tests verifying that attacker-controllable exemptions are removed.
- (a) /bin/sh then /etc/passwd read-only scores 8.0 and sensitive_file_count is 1
- (b) a process whose execve filename is /tmp/bash opening /etc/passwd is sensitive
- (c) an execve with empty filename and argv[0]="id" is not benign and carries the new flag
"""
from graph.builder import build_cascade_graph
from monitor.ebpf_schema import (
    TRACETREE_EVENT_EXEC,
    TRACETREE_EVENT_OPENAT,
    encode_event,
    map_ebpf_to_parsed_data,
)


def test_bin_sh_then_passwd_scores_8_and_sensitive_file_count_1():
    """/bin/sh then /etc/passwd read-only scores 8.0 and sensitive_file_count is 1."""
    raw = [
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 5001, "tid": 5001, "ts_ns": 1000, "start_time_ns": 10, "comm": "sh"},
            {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 5001, "tid": 5001, "ts_ns": 2000, "start_time_ns": 10, "comm": "sh"},
            {"dfd": -100, "path": "/etc/passwd", "flags_raw": 0, "mode": 0, "retval": 0},
        ),
    ]
    parsed = map_ebpf_to_parsed_data(raw)
    open_evts = [e for e in parsed["events"] if e["type"] == "openat"]
    assert len(open_evts) == 1
    assert open_evts[0]["severity"] == 8.0
    assert open_evts[0]["details"]["sensitive"] is True

    graph = build_cascade_graph(parsed)
    assert graph["stats"]["sensitive_file_count"] == 1
    assert any("/etc/passwd" in f for f in parsed["flags"])


def test_tmp_bash_opening_passwd_is_sensitive():
    """A process whose execve filename is /tmp/bash opening /etc/passwd is sensitive."""
    raw = [
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 5002, "tid": 5002, "ts_ns": 1000, "start_time_ns": 20, "comm": "bash"},
            {"filename": "/tmp/bash", "argv": "/tmp/bash", "retval": 0},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 5002, "tid": 5002, "ts_ns": 2000, "start_time_ns": 20, "comm": "bash"},
            {"dfd": -100, "path": "/etc/passwd", "flags_raw": 0, "mode": 0, "retval": 0},
        ),
    ]
    parsed = map_ebpf_to_parsed_data(raw)
    open_evts = [e for e in parsed["events"] if e["type"] == "openat"]
    assert len(open_evts) == 1
    assert open_evts[0]["severity"] == 8.0
    assert open_evts[0]["details"]["sensitive"] is True

    graph = build_cascade_graph(parsed)
    assert graph["stats"]["sensitive_file_count"] == 1
    assert any("/etc/passwd" in f for f in parsed["flags"])


def test_execve_empty_filename_argv_id_not_benign_and_carries_flag():
    """An execve with empty filename and argv[0]='id' is not benign and carries the new flag."""
    raw = [
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 5003, "tid": 5003, "ts_ns": 1000, "start_time_ns": 30, "comm": "id"},
            {"filename": "", "argv": "id -u", "retval": 0},
        ),
    ]
    parsed = map_ebpf_to_parsed_data(raw)
    exec_evts = [e for e in parsed["events"] if e["type"] == "execve"]
    assert len(exec_evts) == 1
    evt = exec_evts[0]
    assert evt["details"]["benign"] is False
    assert evt["details"]["execve_filename_unreadable"] is True
    assert evt["details"]["name_unverified"] is True
    assert "execve_filename_unreadable" in parsed["flags"]
    assert "execve_filename_unreadable" in evt["details"]["flags"]
    assert parsed["processes"][evt["pid"]]["command"] == "id"
