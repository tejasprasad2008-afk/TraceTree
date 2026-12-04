"""
Tier 3 Pairwise Cross-Feature Combination Tests (>= 7 tests).

Exercises multi-feature chains across `EbpfEngine` + `loader_shim.py`,
`map_ebpf_to_parsed_data`, `build_cascade_graph`, `detect_anomaly`,
`build_behavior_receipt`, `generate_sarif_report`, and `sandbox.run_sandbox` -> `cli.py`.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any, Dict
from unittest.mock import MagicMock, patch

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
    TRACETREE_EVENT_LOST,
    TRACETREE_EVENT_OPENAT,
    TRACETREE_EVENT_PTRACE,
    TRACETREE_LOST_RESERVE_FAIL,
)
from monitor.sarif import generate_sarif_report
from monitor.signatures import load_signatures, match_signatures
from monitor.timeline import detect_temporal_patterns
from orchestrator.ai_mesh import build_behavior_receipt
from tests.e2e.conftest import supports_pre_exec_node_isolation

pytestmark = pytest.mark.e2e


def _run_shim(monkeypatch: pytest.MonkeyPatch, shim_loader_path: str, scenario: Dict[str, Any]):
    monkeypatch.setenv("TRACETREE_SHIM_SCENARIO", json.dumps(scenario))
    eng = EbpfEngine(cgroup_id=8888, loader_path=shim_loader_path, timeout=10.0, check_platform=False)
    parsed = eng.run(timeout=10.0)
    return eng, parsed


def test_t3_01_benign_full_lifecycle_pipeline(
    isolated_env: Dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    shim_loader_path: str,
) -> None:
    clear_model_cache()
    try:
        scenario = {
            "events": [
                {
                    "event_type": TRACETREE_EVENT_EXEC,
                    "header": {"tgid": 100, "tid": 100, "ts_ns": 1_000_000, "start_time_ns": 10, "comm": "sh"},
                    "payload": {"filename": "/bin/sh", "argv": "/bin/sh benign.sh", "retval": 0},
                },
                {
                    "event_type": TRACETREE_EVENT_FORK,
                    "header": {"tgid": 100, "tid": 100, "ts_ns": 2_000_000, "start_time_ns": 10, "comm": "sh"},
                    "payload": {"child_tgid": 101, "child_tid": 101, "child_start_time_ns": 20},
                },
                {
                    "event_type": TRACETREE_EVENT_EXEC,
                    "header": {"tgid": 101, "tid": 101, "ts_ns": 3_000_000, "start_time_ns": 20, "comm": "echo"},
                    "payload": {"filename": "/bin/sh", "argv": "/bin/sh -c echo ok", "retval": 0},
                },
                {
                    "event_type": TRACETREE_EVENT_OPENAT,
                    "header": {"tgid": 101, "tid": 101, "ts_ns": 4_000_000, "start_time_ns": 20, "comm": "echo"},
                    "payload": {"dfd": -100, "path": "/tmp/benign.txt", "flags": 0, "mode": 0},
                },
                {
                    "event_type": TRACETREE_EVENT_CONNECT,
                    "header": {"tgid": 101, "tid": 101, "ts_ns": 5_000_000, "start_time_ns": 20, "comm": "echo"},
                    "payload": {
                        "family": 2,
                        "port": 18080,
                        "addr_class": TRACETREE_ADDR_LOOPBACK,
                        "addr_bytes": list(socket.inet_aton("127.0.0.1")) + [0] * 12,
                    },
                },
                {
                    "event_type": TRACETREE_EVENT_EXIT,
                    "header": {"tgid": 101, "tid": 101, "ts_ns": 6_000_000, "start_time_ns": 20, "comm": "echo"},
                    "payload": {"exit_code": 0, "signal": 0, "is_group_exit": True},
                },
            ]
        }
        eng, parsed = _run_shim(monkeypatch, shim_loader_path, scenario)
        graph = build_cascade_graph(parsed)
        verdict = detect_anomaly(graph, parsed)
        assert verdict.is_malicious is False

        log_path = isolated_env["work_dir"] / "benign_ebpf.json"
        log_path.write_text(json.dumps(parsed), encoding="utf-8")
        receipt = build_behavior_receipt(
            target="benign.sh",
            target_type="shell",
            verdict=verdict,
            graph_data=graph,
            parsed_data=parsed,
            sig_matches=[],
            temp_patterns=[],
            yara_matches=[],
            log_path=str(log_path),
        )
        assert receipt["verdict"]["decision"] == "clean"
        assert eng.stats["corrupt_records_count"] == 0
    finally:
        clear_model_cache()


def test_t3_02_malicious_cascade_fork_exec_shadow_metadata_c2_ptrace(
    isolated_env: Dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    shim_loader_path: str,
) -> None:
    clear_model_cache()
    try:
        scenario = {
            "events": [
                {
                    "event_type": TRACETREE_EVENT_EXEC,
                    "header": {"tgid": 200, "tid": 200, "ts_ns": 1_000_000, "start_time_ns": 10, "comm": "sh"},
                    "payload": {"filename": "/bin/sh", "argv": "/bin/sh evil.sh", "retval": 0},
                },
                {
                    "event_type": TRACETREE_EVENT_FORK,
                    "header": {"tgid": 200, "tid": 200, "ts_ns": 2_000_000, "start_time_ns": 10, "comm": "sh"},
                    "payload": {"child_tgid": 201, "child_tid": 201, "child_start_time_ns": 20},
                },
                {
                    "event_type": TRACETREE_EVENT_EXEC,
                    "header": {"tgid": 201, "tid": 201, "ts_ns": 3_000_000, "start_time_ns": 20, "comm": "dropper"},
                    "payload": {"filename": "/tmp/dropper", "argv": "/tmp/dropper --run", "retval": 0},
                },
                {
                    "event_type": TRACETREE_EVENT_OPENAT,
                    "header": {"tgid": 201, "tid": 201, "ts_ns": 4_000_000, "start_time_ns": 20, "comm": "dropper"},
                    "payload": {"dfd": -100, "path": "/etc/shadow", "flags": 0, "mode": 0},
                },
                {
                    "event_type": TRACETREE_EVENT_CONNECT,
                    "header": {"tgid": 201, "tid": 201, "ts_ns": 5_000_000, "start_time_ns": 20, "comm": "dropper"},
                    "payload": {
                        "family": 2,
                        "port": 80,
                        "addr_class": TRACETREE_ADDR_PRIVATE,
                        "addr_bytes": list(socket.inet_aton("169.254.169.254")) + [0] * 12,
                    },
                },
                {
                    "event_type": TRACETREE_EVENT_CONNECT,
                    "header": {"tgid": 201, "tid": 201, "ts_ns": 6_000_000, "start_time_ns": 20, "comm": "dropper"},
                    "payload": {
                        "family": 2,
                        "port": 4444,
                        "addr_class": TRACETREE_ADDR_PUBLIC,
                        "addr_bytes": list(socket.inet_aton("45.33.32.156")) + [0] * 12,
                    },
                },
                {
                    "event_type": TRACETREE_EVENT_PTRACE,
                    "header": {"tgid": 201, "tid": 201, "ts_ns": 7_000_000, "start_time_ns": 20, "comm": "dropper"},
                    "payload": {"request": 16, "target_pid": 1, "retval": 0},
                },
            ]
        }
        _, parsed = _run_shim(monkeypatch, shim_loader_path, scenario)
        sigs = match_signatures(parsed, load_signatures())
        temps = detect_temporal_patterns(parsed)
        parsed["stats"] = {"temporal_pattern_count": len(temps)}
        graph = build_cascade_graph(parsed, sigs)
        verdict = detect_anomaly(graph, parsed)

        assert verdict.is_malicious is True
        assert verdict.risk_score >= 75.0
        assert graph["stats"]["sensitive_file_count"] == 1
        assert graph["stats"]["network_conn_count"] == 2

        sarif_path = isolated_env["work_dir"] / "malicious.sarif.json"
        sarif = json.loads(
            generate_sarif_report(
                target="evil.sh",
                parsed_data=parsed,
                graph_data=graph,
                signature_matches=sigs,
                temporal_patterns=temps,
                is_malicious=verdict.is_malicious,
                confidence=verdict.risk_score,
                output_path=str(sarif_path),
            )
        )
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) >= 1

        log_path = isolated_env["work_dir"] / "mal_ebpf.json"
        log_path.write_text(json.dumps(parsed), encoding="utf-8")
        receipt = build_behavior_receipt(
            target="evil.sh",
            target_type="shell",
            verdict=verdict,
            graph_data=graph,
            parsed_data=parsed,
            sig_matches=sigs,
            temp_patterns=temps,
            yara_matches=[],
            log_path=str(log_path),
        )
        assert receipt["verdict"]["decision"] == "malicious"
    finally:
        clear_model_cache()


def test_t3_03_lost_gap_with_unknown_origin_no_exec_and_post_gap_recovery(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    scenario = {
        "events": [
            {
                "event_type": TRACETREE_EVENT_EXEC,
                "header": {"tgid": 300, "tid": 300, "ts_ns": 1_000_000, "start_time_ns": 10, "comm": "sh"},
                "payload": {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
            },
            {
                "event_type": TRACETREE_EVENT_LOST,
                "header": {"tgid": 300, "tid": 300, "ts_ns": 2_000_000, "start_time_ns": 10, "comm": "sh"},
                "payload": {
                    "lost_count": 125,
                    "window_start_ns": 1_500_000,
                    "window_end_ns": 2_000_000,
                    "reason_code": TRACETREE_LOST_RESERVE_FAIL,
                },
            },
            {
                "event_type": TRACETREE_EVENT_EXIT,
                "header": {"tgid": 399, "tid": 399, "ts_ns": 3_000_000, "start_time_ns": 99, "comm": "lost_child"},
                "payload": {"exit_code": 0, "signal": 0, "is_group_exit": True},
            },
            {
                "event_type": TRACETREE_EVENT_FORK,
                "header": {"tgid": 300, "tid": 300, "ts_ns": 4_000_000, "start_time_ns": 10, "comm": "sh"},
                "payload": {"child_tgid": 301, "child_tid": 301, "child_start_time_ns": 30},
            },
            {
                "event_type": TRACETREE_EVENT_OPENAT,
                "header": {"tgid": 300, "tid": 300, "ts_ns": 5_000_000, "start_time_ns": 10, "comm": "sh"},
                "payload": {"dfd": -100, "path": "/etc/passwd", "flags": 0, "mode": 0},
            },
        ]
    }
    _, parsed = _run_shim(monkeypatch, shim_loader_path, scenario)
    graph = build_cascade_graph(parsed)

    assert "after_gap_unknown_origin" in parsed["flags"]
    assert "after_gap_no_exec" in parsed["flags"]
    assert any(n["data"]["type"] == "gap" for n in graph["nodes"])
    assert any(e["data"]["label"] == "telemetry_gap" for e in graph["edges"])
    assert "/etc/passwd" in parsed["processes"]["300"]["files"]


def test_t3_04_pre_exec_runc_init_plus_post_exec_sh_m2_aware(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    scenario = {
        "events": [
            {
                "event_type": TRACETREE_EVENT_OPENAT,
                "header": {"tgid": 400, "tid": 400, "ts_ns": 1000, "start_time_ns": 10, "comm": "runc:[2:INIT]"},
                "payload": {"dfd": -100, "path": "/etc/passwd", "flags": 0, "mode": 0},
            },
            {
                "event_type": TRACETREE_EVENT_OPENAT,
                "header": {"tgid": 400, "tid": 400, "ts_ns": 1500, "start_time_ns": 10, "comm": "runc:[2:INIT]"},
                "payload": {"dfd": 11, "path": "5", "flags": 0, "mode": 0},
            },
            {
                "event_type": TRACETREE_EVENT_EXEC,
                "header": {"tgid": 400, "tid": 400, "ts_ns": 2000, "start_time_ns": 10, "comm": "sh"},
                "payload": {"filename": "/bin/sh", "argv": "/bin/sh -c echo ok", "retval": 0},
            },
            {
                "event_type": TRACETREE_EVENT_OPENAT,
                "header": {"tgid": 400, "tid": 400, "ts_ns": 3000, "start_time_ns": 10, "comm": "sh"},
                "payload": {"dfd": -100, "path": "/tmp/ok.txt", "flags": 0, "mode": 0},
            },
        ]
    }
    _, parsed = _run_shim(monkeypatch, shim_loader_path, scenario)
    graph = build_cascade_graph(parsed)

    assert parsed["events"][0]["phase"] == "pre_exec"
    assert parsed["events"][1]["phase"] == "pre_exec"
    assert parsed["events"][2]["phase"] == "post_exec"
    assert parsed["events"][3]["phase"] == "post_exec"
    if supports_pre_exec_node_isolation():
        node_ids = {n["data"]["id"] for n in graph["nodes"]}
        assert any("#pre_exec" in nid or "runtime_init" in nid for nid in node_ids)
        assert graph["stats"]["sensitive_file_count"] == 0


def test_t3_05_pid_reuse_across_parent_child_and_sensitive_file_attribution(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    scenario = {
        "events": [
            {
                "event_type": TRACETREE_EVENT_EXEC,
                "header": {"tgid": 500, "tid": 500, "ts_ns": 1000, "start_time_ns": 100, "comm": "sh"},
                "payload": {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
            },
            {
                "event_type": TRACETREE_EVENT_EXIT,
                "header": {"tgid": 500, "tid": 500, "ts_ns": 2000, "start_time_ns": 100, "comm": "sh"},
                "payload": {"exit_code": 0, "signal": 0, "is_group_exit": True},
            },
            {
                "event_type": TRACETREE_EVENT_FORK,
                "header": {"tgid": 1, "tid": 1, "ts_ns": 3000, "start_time_ns": 1, "comm": "init"},
                "payload": {"child_tgid": 500, "child_tid": 500, "child_start_time_ns": 200},
            },
            {
                "event_type": TRACETREE_EVENT_EXEC,
                "header": {"tgid": 500, "tid": 500, "ts_ns": 4000, "start_time_ns": 200, "comm": "cat"},
                "payload": {"filename": "/bin/cat", "argv": "/bin/cat /etc/shadow", "retval": 0},
            },
            {
                "event_type": TRACETREE_EVENT_OPENAT,
                "header": {"tgid": 500, "tid": 500, "ts_ns": 5000, "start_time_ns": 200, "comm": "cat"},
                "payload": {"dfd": -100, "path": "/etc/shadow", "flags": 0, "mode": 0},
            },
        ]
    }
    _, parsed = _run_shim(monkeypatch, shim_loader_path, scenario)
    graph = build_cascade_graph(parsed)
    assert "500" in parsed["processes"]
    assert "500#200" in parsed["processes"]
    assert parsed["parent_map"]["500#200"] == "1"
    assert "/etc/shadow" in parsed["processes"]["500#200"]["files"]
    assert "/etc/shadow" not in parsed["processes"]["500"]["files"]
    open_edges = [
        e for e in graph["edges"]
        if e["data"]["source"] == "500#200" and e["data"]["target"] == "file_/etc/shadow"
    ]
    assert len(open_edges) == 1


def test_t3_06_stream_warnings_corrupt_and_nonzero_exit_flow_to_receipt(
    isolated_env: Dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    shim_loader_path: str,
) -> None:
    clear_model_cache()
    try:
        scenario = {
            "events": [
                {
                    "event_type": TRACETREE_EVENT_EXEC,
                    "header": {"tgid": 600, "tid": 600, "ts_ns": 1000, "start_time_ns": 1, "comm": "sh"},
                    "payload": {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
                }
            ],
            "inject_corrupt_hex": "deadbeef" * 24,
            "inject_corrupt_position": "before",
            "exit_code": 3,
        }
        eng, parsed = _run_shim(monkeypatch, shim_loader_path, scenario)
        assert eng.stats["events_decoded"] == 1
        assert any("stream framing warning" in f for f in parsed["flags"])
        assert any("exited with error code 3" in f for f in parsed["flags"])

        graph = build_cascade_graph(parsed)
        verdict = detect_anomaly(graph, parsed)
        log_path = isolated_env["work_dir"] / "warn_ebpf.json"
        log_path.write_text(json.dumps(parsed), encoding="utf-8")
        receipt = build_behavior_receipt(
            target="warn.sh",
            target_type="shell",
            verdict=verdict,
            graph_data=graph,
            parsed_data=parsed,
            sig_matches=[],
            temp_patterns=[],
            yara_matches=[],
            log_path=str(log_path),
        )
        assert receipt["schema"] == "tracetree.behavior_receipt.v1"
    finally:
        clear_model_cache()


def test_t3_07_sarif_secret_redaction_end_to_end(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    secret_key = "AKIA1234567890ABCDEF"
    scenario = {
        "events": [
            {
                "event_type": TRACETREE_EVENT_EXEC,
                "header": {"tgid": 700, "tid": 700, "ts_ns": 1000, "start_time_ns": 1, "comm": "curl"},
                "payload": {
                    "filename": "/tmp/exfil",
                    "argv": f"/tmp/exfil --token password=supersecret {secret_key}",
                    "retval": 0,
                },
            }
        ]
    }
    _, parsed = _run_shim(monkeypatch, shim_loader_path, scenario)
    sigs = match_signatures(parsed, load_signatures())
    graph = build_cascade_graph(parsed, sigs)
    sarif_str = generate_sarif_report(
        target=f"pkg_{secret_key}",
        parsed_data=parsed,
        graph_data=graph,
        signature_matches=sigs,
        is_malicious=True,
        confidence=80.0,
    )
    assert secret_key not in sarif_str
    assert "[REDACTED:AWS_ACCESS_KEY]" in sarif_str


def test_t3_08_run_sandbox_and_perform_analysis_with_shim_subprocess(
    isolated_env: Dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    shim_loader_path: str,
) -> None:
    """
    Exercise real `sandbox.run_sandbox(..., engine='ebpf')` + `cli.perform_analysis(..., engine='ebpf')`
    with `EbpfEngine` spawning real `loader_shim.py`, stubbing only external Docker/kernel boundaries.
    """
    import cli
    from rich.console import Console
    from rich.progress import Progress

    clear_model_cache()
    try:
        work_dir: Path = isolated_env["work_dir"]
        target_sh = work_dir / "sample_target.sh"
        target_sh.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

        scenario = {
            "events": [
                {
                    "event_type": TRACETREE_EVENT_EXEC,
                    "header": {"tgid": 800, "tid": 800, "ts_ns": 1_000_000, "start_time_ns": 10, "comm": "sh"},
                    "payload": {"filename": "/bin/sh", "argv": "/bin/sh /samples/sample_target.sh", "retval": 0},
                },
                {
                    "event_type": TRACETREE_EVENT_OPENAT,
                    "header": {"tgid": 800, "tid": 800, "ts_ns": 2_000_000, "start_time_ns": 10, "comm": "sh"},
                    "payload": {"dfd": -100, "path": "/etc/shadow", "flags": 0, "mode": 0},
                },
            ]
        }
        monkeypatch.setenv("TRACETREE_SHIM_SCENARIO", json.dumps(scenario))

        captured_commands: list = []

        class _FakeContainer:
            id = "deadbeef1234"
            status = "running"
            attrs = {"Id": "deadbeef1234", "State": {"Pid": 99999, "Status": "running", "ExitCode": 0}}

            def reload(self) -> None:
                # Transition to exited once gate start file has been touched
                for host_dir in captured_gate_dirs:
                    if (Path(host_dir) / "start").exists():
                        self.status = "exited"
                        self.attrs["State"]["Status"] = "exited"

            def remove(self, force: bool = False) -> None:
                pass

        captured_gate_dirs: list = []

        class _FakeContainers:
            def run(self, **kwargs: Any) -> _FakeContainer:
                captured_commands.append(kwargs.get("command"))
                for host_dir, mount_info in kwargs.get("volumes", {}).items():
                    if mount_info.get("bind") == "/tracetree_gate":
                        captured_gate_dirs.append(host_dir)
                return _FakeContainer()

        fake_client = MagicMock()
        fake_client.containers = _FakeContainers()

        from monitor.ebpf_engine import check_ebpf_availability

        with (
            patch(
                "sandbox.sandbox.check_ebpf_prerequisites",
                side_effect=lambda loader_path="tracetree-loader": check_ebpf_availability(
                    loader_path=loader_path, enforce_platform=False
                ),
            ),
            patch("sandbox.sandbox.docker.from_env", return_value=fake_client),
            patch("sandbox.sandbox.find_container_cgroup_id", return_value=424242),
        ):
            with Progress(console=Console(quiet=True)) as progress:
                is_malicious, verdict, graph_data, parsed_data, _, _, _, _, log_path = cli.perform_analysis(
                    target=str(target_sh),
                    target_type="shell",
                    progress=progress,
                    console=Console(quiet=True),
                    workspace_root=str(work_dir),
                    engine="ebpf",
                    loader_path=shim_loader_path,
                )

        assert log_path is not None and Path(log_path).is_file()
        assert Path(log_path).name.endswith("_shell_ebpf.json")
        assert parsed_data["event_count"] == 2
        assert graph_data["stats"]["sensitive_file_count"] == 1
        assert captured_commands and "/tracetree_gate/start" in captured_commands[0][2]
        assert "strace " not in captured_commands[0][2]
        risk_val = float(verdict.risk_score if hasattr(verdict, "risk_score") else verdict)
        assert risk_val > 0.0
        assert isinstance(is_malicious, bool)
    finally:
        clear_model_cache()


def test_t3_09_temporal_pattern_and_signature_synergy(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    clear_model_cache()
    try:
        scenario = {
            "events": [
                {
                    "event_type": TRACETREE_EVENT_FORK,
                    "header": {"tgid": 900, "tid": 900, "ts_ns": 1_000_000, "start_time_ns": 10, "comm": "sh"},
                    "payload": {"child_tgid": 901, "child_tid": 901, "child_start_time_ns": 20},
                },
                {
                    "event_type": TRACETREE_EVENT_EXEC,
                    "header": {"tgid": 901, "tid": 901, "ts_ns": 2_000_000, "start_time_ns": 20, "comm": "sh"},
                    "payload": {"filename": "/tmp/stealer", "argv": "/tmp/stealer", "retval": 0},
                },
                {
                    "event_type": TRACETREE_EVENT_OPENAT,
                    "header": {"tgid": 901, "tid": 901, "ts_ns": 3_000_000, "start_time_ns": 20, "comm": "sh"},
                    "payload": {"dfd": -100, "path": "/etc/shadow", "flags": 0, "mode": 0},
                },
                {
                    "event_type": TRACETREE_EVENT_CONNECT,
                    "header": {"tgid": 901, "tid": 901, "ts_ns": 4_000_000, "start_time_ns": 20, "comm": "sh"},
                    "payload": {
                        "family": 2,
                        "port": 4444,
                        "addr_class": TRACETREE_ADDR_PUBLIC,
                        "addr_bytes": list(socket.inet_aton("198.51.100.2")) + [0] * 12,
                    },
                },
            ]
        }
        _, parsed = _run_shim(monkeypatch, shim_loader_path, scenario)
        sigs = match_signatures(parsed, load_signatures())
        temps = detect_temporal_patterns(parsed)
        parsed["stats"] = {"temporal_pattern_count": len(temps)}
        graph = build_cascade_graph(parsed, sigs)
        verdict = detect_anomaly(graph, parsed)
        assert len(sigs) >= 1 or len(temps) >= 1
        assert verdict.is_malicious is True
    finally:
        clear_model_cache()
