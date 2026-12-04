"""
strace vs --engine=ebpf Quantitative Parity Tests.

Includes offline fixture parity tests (using real `parse_strace_log` +
`EbpfEngine` via `loader_shim.py` + `parity.compare_strace_vs_ebpf`) and
live Docker parity tests (`@pytest.mark.ebpf_live`, `@pytest.mark.docker`, `@pytest.mark.parity`).
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

from graph.builder import build_cascade_graph
from ml.detector import clear_model_cache, detect_anomaly
from monitor.ebpf_engine import EbpfEngine
from monitor.ebpf_schema import (
    TRACETREE_ADDR_LOOPBACK,
    TRACETREE_ADDR_PRIVATE,
    TRACETREE_ADDR_PUBLIC,
    TRACETREE_EVENT_CONNECT,
    TRACETREE_EVENT_EXEC,
    TRACETREE_EVENT_EXIT,
    TRACETREE_EVENT_FORK,
    TRACETREE_EVENT_OPENAT,
    TRACETREE_EVENT_PTRACE,
    encode_event,
    map_ebpf_to_parsed_data,
)
from monitor.parser import parse_strace_log
from tests.e2e.conftest import WORKLOADS_DIR, assert_zero_ebpf_leaks
from tests.e2e.parity import (
    DOCUMENTED_DELTAS,
    compare_strace_vs_ebpf,
    format_parity_report,
    normalize_parsed_data,
)
from tests.e2e.run_kali_e2e import _unpack_ebpf_sandbox_result

pytestmark = [pytest.mark.e2e, pytest.mark.parity]


def test_parity_offline_benign_workload(
    isolated_env: Dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    shim_loader_path: str,
) -> None:
    clear_model_cache()
    try:
        strace_log = isolated_env["work_dir"] / "benign_strace.log"
        strace_log.write_text(
            "10:00:00.000001 [100] execve(\"/bin/bash\", [\"bash\", \"benign.sh\"], 0x0) = 0\n"
            "10:00:00.001000 [100] clone(child_stack=NULL) = 101\n"
            "10:00:00.002000 [101] execve(\"/bin/sh\", [\"sh\", \"-c\", \"echo ok\"], 0x0) = 0\n"
            "10:00:00.003000 [101] openat(AT_FDCWD, \"/tmp/benign.txt\", O_RDONLY) = 3\n"
            "10:00:00.004000 [101] read(3, \"ok\\n\", 3) = 3\n",
            encoding="utf-8",
        )
        strace_parsed = parse_strace_log(str(strace_log))
        strace_verdict = detect_anomaly(build_cascade_graph(strace_parsed), strace_parsed)

        scenario = {
            "events": [
                {
                    "event_type": TRACETREE_EVENT_OPENAT,
                    "header": {"tgid": 200, "tid": 200, "ts_ns": 500_000, "start_time_ns": 10, "comm": "runc:[2:INIT]"},
                    "payload": {"dfd": -100, "path": "/etc/ld.so.cache"},
                },
                {
                    "event_type": TRACETREE_EVENT_EXEC,
                    "header": {"tgid": 200, "tid": 200, "ts_ns": 750_000, "start_time_ns": 10, "comm": "bash"},
                    "payload": {"filename": "/bin/bash", "argv": "/bin/bash benign.sh", "retval": 0},
                },
                {
                    "event_type": TRACETREE_EVENT_FORK,
                    "header": {"tgid": 200, "tid": 200, "ts_ns": 1_000_000, "start_time_ns": 10, "comm": "bash"},
                    "payload": {"child_tgid": 201, "child_tid": 201, "child_start_time_ns": 20},
                },
                {
                    "event_type": TRACETREE_EVENT_EXEC,
                    "header": {"tgid": 201, "tid": 201, "ts_ns": 2_000_000, "start_time_ns": 20, "comm": "sh"},
                    "payload": {"filename": "/bin/sh", "argv": "/bin/sh -c echo ok", "retval": 0},
                },
                {
                    "event_type": TRACETREE_EVENT_OPENAT,
                    "header": {"tgid": 201, "tid": 201, "ts_ns": 3_000_000, "start_time_ns": 20, "comm": "sh"},
                    "payload": {"dfd": -100, "path": "/tmp/benign.txt"},
                },
                {
                    "event_type": TRACETREE_EVENT_EXIT,
                    "header": {"tgid": 201, "tid": 201, "ts_ns": 4_000_000, "start_time_ns": 20, "comm": "sh"},
                    "payload": {"exit_code": 0, "signal": 0, "is_group_exit": True},
                },
            ]
        }
        monkeypatch.setenv("TRACETREE_SHIM_SCENARIO", json.dumps(scenario))
        eng = EbpfEngine(cgroup_id=9100, loader_path=shim_loader_path, check_platform=False)
        ebpf_parsed = eng.run(timeout=5.0)
        ebpf_verdict = detect_anomaly(build_cascade_graph(ebpf_parsed), ebpf_parsed)

        report = compare_strace_vs_ebpf(
            strace_parsed,
            ebpf_parsed,
            strace_verdict=strace_verdict,
            ebpf_verdict=ebpf_verdict,
        )
        assert report["verdict_match"] is True
        assert report["strace_verdict"]["is_malicious"] is False
        assert report["shared_sets"]["execve_binaries"]["recall_ebpf_over_strace"] == 1.0
        assert report["shared_sets"]["absolute_openat_paths"]["recall_ebpf_over_strace"] == 1.0
        assert report["ebpf_counts"]["pre_exec_events_excluded"] == 1
    finally:
        clear_model_cache()


def test_parity_offline_malicious_workload(
    isolated_env: Dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    shim_loader_path: str,
) -> None:
    clear_model_cache()
    try:
        strace_log = isolated_env["work_dir"] / "mal_strace.log"
        strace_log.write_text(
            "10:00:00.000001 [100] execve(\"/bin/bash\", [\"bash\", \"evil.sh\"], 0x0) = 0\n"
            "10:00:00.001000 [100] clone(child_stack=NULL) = 101\n"
            "10:00:00.002000 [101] execve(\"/tmp/dropper\", [\"/tmp/dropper\"], 0x0) = 0\n"
            "10:00:00.003000 [101] openat(AT_FDCWD, \"/etc/shadow\", O_RDONLY) = 3\n"
            "10:00:00.004000 [101] connect(4, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr(\"169.254.169.254\")}, 16) = 0\n"
            "10:00:00.005000 [101] connect(5, {sa_family=AF_INET, sin_port=htons(4444), sin_addr=inet_addr(\"203.0.113.5\")}, 16) = 0\n"
            "10:00:00.006000 [101] ptrace(PTRACE_ATTACH, 1, NULL, NULL) = 0\n",
            encoding="utf-8",
        )
        strace_parsed = parse_strace_log(str(strace_log))
        strace_verdict = detect_anomaly(build_cascade_graph(strace_parsed), strace_parsed)

        scenario = {
            "events": [
                {
                    "event_type": TRACETREE_EVENT_FORK,
                    "header": {"tgid": 200, "tid": 200, "ts_ns": 1_000_000, "start_time_ns": 10, "comm": "bash"},
                    "payload": {"child_tgid": 201, "child_tid": 201, "child_start_time_ns": 20},
                },
                {
                    "event_type": TRACETREE_EVENT_EXEC,
                    "header": {"tgid": 201, "tid": 201, "ts_ns": 2_000_000, "start_time_ns": 20, "comm": "dropper"},
                    "payload": {"filename": "/tmp/dropper", "argv": "/tmp/dropper", "retval": 0},
                },
                {
                    "event_type": TRACETREE_EVENT_OPENAT,
                    "header": {"tgid": 201, "tid": 201, "ts_ns": 3_000_000, "start_time_ns": 20, "comm": "dropper"},
                    "payload": {"dfd": -100, "path": "/etc/shadow"},
                },
                {
                    "event_type": TRACETREE_EVENT_CONNECT,
                    "header": {"tgid": 201, "tid": 201, "ts_ns": 4_000_000, "start_time_ns": 20, "comm": "dropper"},
                    "payload": {
                        "family": 2,
                        "port": 80,
                        "addr_class": TRACETREE_ADDR_PRIVATE,
                        "addr_bytes": list(socket.inet_aton("169.254.169.254")) + [0] * 12,
                    },
                },
                {
                    "event_type": TRACETREE_EVENT_CONNECT,
                    "header": {"tgid": 201, "tid": 201, "ts_ns": 5_000_000, "start_time_ns": 20, "comm": "dropper"},
                    "payload": {
                        "family": 2,
                        "port": 4444,
                        "addr_class": TRACETREE_ADDR_PUBLIC,
                        "addr_bytes": list(socket.inet_aton("203.0.113.5")) + [0] * 12,
                    },
                },
                {
                    "event_type": TRACETREE_EVENT_PTRACE,
                    "header": {"tgid": 201, "tid": 201, "ts_ns": 6_000_000, "start_time_ns": 20, "comm": "dropper"},
                    "payload": {"request": 16, "target_pid": 1, "retval": 0},
                },
            ]
        }
        monkeypatch.setenv("TRACETREE_SHIM_SCENARIO", json.dumps(scenario))
        eng = EbpfEngine(cgroup_id=9200, loader_path=shim_loader_path, check_platform=False)
        ebpf_parsed = eng.run(timeout=5.0)
        ebpf_verdict = detect_anomaly(build_cascade_graph(ebpf_parsed), ebpf_parsed)

        report = compare_strace_vs_ebpf(
            strace_parsed,
            ebpf_parsed,
            strace_verdict=strace_verdict,
            ebpf_verdict=ebpf_verdict,
        )
        assert report["verdict_match"] is True
        assert report["strace_verdict"]["is_malicious"] is True
        assert report["ebpf_verdict"]["is_malicious"] is True
        assert report["shared_sets"]["execve_binaries"]["recall_ebpf_over_strace"] == 1.0
        assert report["shared_sets"]["sensitive_paths"]["recall_ebpf_over_strace"] == 1.0
        assert report["shared_sets"]["connect_endpoints"]["recall_ebpf_over_strace"] == 1.0
    finally:
        clear_model_cache()


def test_parity_documented_deltas_and_formatters(isolated_env: Dict[str, Any]) -> None:
    strace_log = isolated_env["work_dir"] / "delta_strace.log"
    strace_log.write_text(
        "10:00:00.000001 [10] execve(\"/bin/bash\", [\"bash\"], 0x0) = 0\n"
        "10:00:00.001000 [11] execve(\"/bin/echo\", [\"echo\"], 0x0) = 0\n"
        "10:00:00.002000 [11] connect(3, {sa_family=AF_INET, sin_port=htons(18080), sin_addr=inet_addr(\"127.0.0.1\")}, 16) = 0\n"
        "10:00:00.003000 [11] write(1, \"ok\", 2) = 2\n",
        encoding="utf-8",
    )
    s_parsed = parse_strace_log(str(strace_log))
    e_parsed = {
        "processes": {"21": {"command": "echo"}},
        "parent_map": {},
        "events": [
            {"pid": "21", "type": "execve", "target": "/bin/echo", "severity": 0.0, "phase": "post_exec", "details": {}},
            {"pid": "21", "type": "connect", "target": "127.0.0.1:18080", "severity": 0.0, "phase": "post_exec", "details": {"retval": None, "attempt": True}},
        ],
        "flags": [],
        "network_destinations": ["127.0.0.1:18080"],
        "total_severity_score": 0.0,
    }
    report = compare_strace_vs_ebpf(s_parsed, e_parsed)
    delta_ids = [d["id"] for d in report["documented_deltas"]]
    assert delta_ids == [d["id"] for d in DOCUMENTED_DELTAS]
    net_delta = [d for d in report["documented_deltas"] if d["id"] == "network_destinations_schema"][0]
    assert net_delta["observed"]["strace_elem_type"] == "dict"
    assert net_delta["observed"]["ebpf_elem_type"] == "str"

    md = format_parity_report(report, fmt="markdown")
    assert "# TraceTree strace vs eBPF Parity Report" in md
    assert "Documented Deltas" in md
    js = json.loads(format_parity_report(report, fmt="json"))
    assert js["strace_counts"]["execve_count"] == 1


def test_parity_relative_at_fdcwd_sensitive_path_and_ipv6_bracket_normalization(
    isolated_env: Dict[str, Any],
) -> None:
    strace_log = isolated_env["work_dir"] / "ipv6_exit_strace.log"
    strace_log.write_text(
        "10:00:00.000001 [30] execve(\"/bin/sh\", [\"sh\"], 0x0) = 0\n"
        "10:00:00.001000 [30] openat(AT_FDCWD, \".ssh/id_rsa\", O_RDONLY) = 3\n"
        "10:00:00.002000 [30] exit_group(0) = ?\n",
        encoding="utf-8",
    )
    strace_parsed = parse_strace_log(str(strace_log))
    # Ensure strace exit_group classification delta is documented and relative sensitive path + IPv6 dict match
    strace_parsed.setdefault("network_destinations", []).append(
        {"ip": "::1", "port": 8080, "category": "suspicious"}
    )
    strace_parsed.setdefault("events", []).append(
        {"pid": "30", "type": "openat", "target": ".ssh/id_rsa", "severity": 8.0, "details": {"sensitive": True}}
    )

    ebpf_parsed = map_ebpf_to_parsed_data([
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 40, "tid": 40, "ts_ns": 1000, "start_time_ns": 1, "comm": "sh"},
            {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 40, "tid": 40, "ts_ns": 2000, "start_time_ns": 1, "comm": "sh"},
            {"dfd": -100, "path": ".ssh/id_rsa", "flags": 0, "mode": 0},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 40, "tid": 40, "ts_ns": 2500, "start_time_ns": 1, "comm": "sh"},
            {"dfd": 11, "path": "5", "flags": 0, "mode": 0},
        ),
        encode_event(
            TRACETREE_EVENT_CONNECT,
            {"tgid": 40, "tid": 40, "ts_ns": 3000, "start_time_ns": 1, "comm": "sh"},
            {
                "family": 10,  # Linux AF_INET6
                "port": 8080,
                "addr_class": TRACETREE_ADDR_LOOPBACK,
                "addr_bytes": socket.inet_pton(socket.AF_INET6, "::1"),
            },
        ),
        encode_event(
            TRACETREE_EVENT_EXIT,
            {"tgid": 40, "tid": 40, "ts_ns": 4000, "start_time_ns": 1, "comm": "sh"},
            {"exit_code": 0, "signal": 0, "is_group_exit": True},
        ),
    ])

    norm_ebpf = normalize_parsed_data(ebpf_parsed, "ebpf")
    assert norm_ebpf["sensitive_paths"] == [".ssh/id_rsa"]
    assert norm_ebpf["connect_endpoints"] == ["[::1]:8080"]

    report = compare_strace_vs_ebpf(strace_parsed, ebpf_parsed)
    assert report["strace_counts"]["exit_count"] == 0
    assert report["ebpf_counts"]["exit_count"] == 1
    assert "exit_group_classification" in [d["id"] for d in report["documented_deltas"]]
    assert report["shared_sets"]["sensitive_paths"]["intersection"] == [".ssh/id_rsa"]
    assert report["shared_sets"]["sensitive_paths"]["recall_ebpf_over_strace"] == 1.0
    assert report["shared_sets"]["connect_endpoints"]["intersection"] == ["[::1]:8080"]
    assert report["shared_sets"]["connect_endpoints"]["strace_only"] == []
    assert report["shared_sets"]["connect_endpoints"]["ebpf_only"] == []
    assert report["shared_sets"]["connect_endpoints"]["recall_ebpf_over_strace"] == 1.0


def test_parity_workload_local_execution(isolated_env: Dict[str, Any]) -> None:
    proc = subprocess.run(
        [sys.executable, str(WORKLOADS_DIR / "parity_workload.py")],
        cwd=str(isolated_env["work_dir"]),
        env=isolated_env["env"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr


# =========================================================================== #
# Live Docker strace vs eBPF Parity Test (auto-skipped on macOS/non-root)
# =========================================================================== #


@pytest.mark.ebpf_live
@pytest.mark.docker
def test_live_strace_vs_ebpf_parity_on_deterministic_workload(
    live_ebpf_docker_env: Dict[str, Any], isolated_env: Dict[str, Any]
) -> None:
    from monitor.parser import parse_strace_log
    from sandbox.sandbox import run_sandbox

    clear_model_cache()
    try:
        work_dir: Path = isolated_env["work_dir"]
        loader = live_ebpf_docker_env["loader_path"]
        parity_sh = work_dir / "parity_workload.sh"
        body = (WORKLOADS_DIR / "parity_workload.py").read_text(encoding="utf-8")
        parity_sh.write_text(
            "#!/usr/bin/env bash\nset -euo pipefail\npython3 - <<'PY_EOF'\n"
            f"{body}\nPY_EOF\n",
            encoding="utf-8",
        )
        os.chmod(parity_sh, 0o755)

        strace_log = run_sandbox(str(parity_sh), "shell", workspace_root=str(work_dir), engine="strace")
        assert isinstance(strace_log, str) and strace_log and Path(strace_log).is_file()
        strace_parsed = parse_strace_log(strace_log)
        strace_verdict = detect_anomaly(build_cascade_graph(strace_parsed), strace_parsed)

        ebpf_res = run_sandbox(
            str(parity_sh), "shell", workspace_root=str(work_dir), engine="ebpf", loader_path=loader
        )
        ebpf_log, ebpf_parsed = _unpack_ebpf_sandbox_result(ebpf_res)
        assert ebpf_log and ebpf_parsed and ebpf_parsed.get("event_count", 0) > 0
        ebpf_verdict = detect_anomaly(build_cascade_graph(ebpf_parsed), ebpf_parsed)

        report = compare_strace_vs_ebpf(
            strace_parsed,
            ebpf_parsed,
            strace_verdict=strace_verdict,
            ebpf_verdict=ebpf_verdict,
        )
        assert report["shared_sets"]["execve_basenames"]["recall_ebpf_over_strace"] == 1.0
        assert "/etc/passwd" in report["shared_sets"]["sensitive_paths"]["intersection"]
        assert len(report["shared_sets"]["connect_endpoints"]["intersection"]) >= 1
        assert_zero_ebpf_leaks()
    finally:
        clear_model_cache()
