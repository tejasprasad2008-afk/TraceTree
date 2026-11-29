"""
Tests verifying Option A implementation:
- /etc/passwd by id, cat and /tmp/bash scores 1.0 and sensitive=False
- /etc/shadow still scores 8.0 and sensitive=True
- two /etc/passwd reads alone do not cross the 15.0 threshold
- an execve with empty filename and argv[0]="id" is not benign and carries the unreadable flag
"""
from graph.builder import build_cascade_graph
from monitor.ebpf_schema import (
    TRACETREE_EVENT_EXEC,
    TRACETREE_EVENT_OPENAT,
    encode_event,
    map_ebpf_to_parsed_data,
)


def test_etc_passwd_by_id_cat_and_tmp_bash_scores_1():
    """/etc/passwd by id, cat and /tmp/bash scores 1.0 and does not count as a sensitive read."""
    for comm_name, bin_path, t_id in [
        ("id", "/usr/bin/id", 5001),
        ("cat", "/usr/bin/cat", 5002),
        ("bash", "/tmp/bash", 5003),
    ]:
        raw = [
            encode_event(
                TRACETREE_EVENT_EXEC,
                {"tgid": t_id, "tid": t_id, "ts_ns": 1000, "start_time_ns": 10, "comm": comm_name},
                {"filename": bin_path, "argv": bin_path, "retval": 0},
            ),
            encode_event(
                TRACETREE_EVENT_OPENAT,
                {"tgid": t_id, "tid": t_id, "ts_ns": 2000, "start_time_ns": 10, "comm": comm_name},
                {"dfd": -100, "path": "/etc/passwd", "flags_raw": 0, "mode": 0, "retval": 0},
            ),
        ]
        parsed = map_ebpf_to_parsed_data(raw)
        open_evts = [e for e in parsed["events"] if e["type"] == "openat"]
        assert len(open_evts) == 1
        assert open_evts[0]["severity"] == 1.0
        assert open_evts[0]["details"]["sensitive"] is False
        assert not any("/etc/passwd" in f for f in parsed["flags"])

        graph = build_cascade_graph(parsed)
        assert graph["stats"]["sensitive_file_count"] == 0
        expected_sev = 7.0 if comm_name == "bash" else 0.0
        assert graph["stats"]["total_severity"] == expected_sev  # non-sensitive file read contributes 0.0 to graph edge severity


def test_etc_shadow_still_scores_8():
    """/etc/shadow still scores 8.0 and counts as a sensitive read."""
    raw = [
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 5010, "tid": 5010, "ts_ns": 1000, "start_time_ns": 20, "comm": "sh"},
            {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 5010, "tid": 5010, "ts_ns": 2000, "start_time_ns": 20, "comm": "sh"},
            {"dfd": -100, "path": "/etc/shadow", "flags_raw": 0, "mode": 0, "retval": 0},
        ),
    ]
    parsed = map_ebpf_to_parsed_data(raw)
    open_evts = [e for e in parsed["events"] if e["type"] == "openat"]
    assert len(open_evts) == 1
    assert open_evts[0]["severity"] == 8.0
    assert open_evts[0]["details"]["sensitive"] is True
    assert any("/etc/shadow" in f for f in parsed["flags"])

    graph = build_cascade_graph(parsed)
    assert graph["stats"]["sensitive_file_count"] == 1
    assert graph["stats"]["total_severity"] >= 8.0


def test_two_etc_passwd_reads_alone_do_not_cross_15_threshold():
    """Two /etc/passwd reads alone score 2.0 total and do not cross the 15.0 threshold."""
    raw = [
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 5020, "tid": 5020, "ts_ns": 1000, "start_time_ns": 30, "comm": "sh"},
            {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 5020, "tid": 5020, "ts_ns": 2000, "start_time_ns": 30, "comm": "sh"},
            {"dfd": -100, "path": "/etc/passwd", "flags_raw": 0, "mode": 0, "retval": 0},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 5020, "tid": 5020, "ts_ns": 3000, "start_time_ns": 30, "comm": "sh"},
            {"dfd": -100, "path": "/etc/passwd", "flags_raw": 0, "mode": 0, "retval": 0},
        ),
    ]
    parsed = map_ebpf_to_parsed_data(raw)
    open_evts = [e for e in parsed["events"] if e["type"] == "openat"]
    assert len(open_evts) == 2
    for evt in open_evts:
        assert evt["severity"] == 1.0
        assert evt["details"]["sensitive"] is False
    assert parsed["total_severity_score"] == 2.0
    assert parsed["total_severity_score"] < 15.0


def test_execve_empty_filename_argv_id_not_benign_and_carries_flag():
    """An execve with empty filename and argv[0]='id' is not benign and carries the new flag."""
    raw = [
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 5030, "tid": 5030, "ts_ns": 1000, "start_time_ns": 40, "comm": "id"},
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
