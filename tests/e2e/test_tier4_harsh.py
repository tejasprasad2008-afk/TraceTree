"""
Tier 4 Harsh Capture & Real-World Workload Tests.

Includes offline/shim verification of all 6 harsh workloads and `run_kali_e2e.py --dry-run`
plus live Linux/Docker/eBPF tests (`@pytest.mark.ebpf_live`, `@pytest.mark.docker`, `@pytest.mark.harsh`)
that verify `bpftool` zero-leak invariants and skip cleanly on macOS/non-root.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List

import pytest

from graph.builder import build_cascade_graph
from ml.detector import clear_model_cache, detect_anomaly
from monitor.ebpf_engine import EbpfEngine
from monitor.ebpf_schema import (
    TRACETREE_EVENT_EXEC,
    TRACETREE_EVENT_EXIT,
    TRACETREE_EVENT_FORK,
    TRACETREE_EVENT_LOST,
    TRACETREE_EVENT_OPENAT,
    TRACETREE_FLAG_TRUNCATED,
    TRACETREE_LOST_RESERVE_FAIL,
    encode_event,
)
from tests.e2e.conftest import (
    PROJECT_ROOT,
    WORKLOADS_DIR,
    assert_zero_ebpf_leaks,
    run_cli_subprocess,
)
from tests.e2e.run_kali_e2e import (
    _pulse_loader_sigstop,
    _run_live,
    _unpack_ebpf_sandbox_result,
    _verify_harsh_fork_storm_parsed,
    _verify_harsh_long_argv_parsed,
    _verify_harsh_many_args_parsed,
    main as kali_runner_main,
)

pytestmark = [pytest.mark.e2e, pytest.mark.harsh]


def _pause_loader(
    loader_path: str,
    stop_evt: threading.Event,
    proc_root: str = "/proc",
    initial_delay_s: float = 0.4,
    pause_s: float = 0.35,
) -> List[int]:
    """Pause only the actual loader binary without signaling self/parent processes."""
    return _pulse_loader_sigstop(
        loader_path,
        stop_evt,
        proc_root=proc_root,
        initial_delay_s=initial_delay_s,
        pause_s=pause_s,
    )


def _stage_py_wrapper(work_dir: Path, py_name: str) -> Path:
    wrapper = work_dir / f"{Path(py_name).stem}.sh"
    body = (WORKLOADS_DIR / py_name).read_text(encoding="utf-8")
    wrapper.write_text(
        "#!/usr/bin/env bash\nset -euo pipefail\npython3 - <<'PY_EOF'\n"
        f"{body}\nPY_EOF\n",
        encoding="utf-8",
    )
    os.chmod(wrapper, 0o755)
    return wrapper


# =========================================================================== #
# Offline / Shim Harsh Verification (Mac + Linux)
# =========================================================================== #


def test_harsh_offline_runner_dry_run_and_workload_smoke(
    isolated_env: Dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    out_json = isolated_env["work_dir"] / "dry_run_report.json"
    rc = kali_runner_main([
        "--dry-run",
        "--work-dir",
        str(isolated_env["work_dir"]),
        "--output-json",
        str(out_json),
    ])
    assert rc == 0
    assert out_json.is_file()
    report = json.loads(out_json.read_text(encoding="utf-8"))
    assert report["passed"] is True
    assert report["manifest"]["valid"] is True
    assert len(report["planned_steps"]) == 12
    _ = capsys.readouterr()

    # Smoke-execute safe local workloads
    for script_name, extra_env in (
        ("harsh_long_argv.py", {}),
        ("harsh_many_args.py", {}),
        ("harsh_fork_storm.py", {"TT_FORK_WAVES": "3", "TT_FORK_BATCH": "5"}),
        ("harsh_ringbuf_overflow.py", {"TT_BURST_WORKERS": "2", "TT_BURST_ITERS": "200"}),
    ):
        env = isolated_env["env"].copy()
        env.update(extra_env)
        proc = subprocess.run(
            [sys.executable, str(WORKLOADS_DIR / script_name)],
            cwd=str(isolated_env["work_dir"]),
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0, f"{script_name} failed: {proc.stderr}"

    early = subprocess.run(
        ["bash", str(WORKLOADS_DIR / "harsh_early_exit.sh")],
        env={**isolated_env["env"], "TT_EARLY_EXIT_CODE": "0"},
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert early.returncode == 0


def test_harsh_shim_long_argv_and_many_args_truncation(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    scenario = {
        "events": [
            {
                "event_type": TRACETREE_EVENT_EXEC,
                "header": {
                    "tgid": 7101,
                    "tid": 7101,
                    "ts_ns": 1000,
                    "start_time_ns": 1,
                    "flags": TRACETREE_FLAG_TRUNCATED,
                    "comm": "echo",
                },
                "payload": {"filename": "/bin/echo", "argv": "A" * 700, "retval": 0},
            },
            {
                "event_type": TRACETREE_EVENT_EXEC,
                "header": {
                    "tgid": 7102,
                    "tid": 7102,
                    "ts_ns": 2000,
                    "start_time_ns": 2,
                    "flags": TRACETREE_FLAG_TRUNCATED,
                    "comm": "echo",
                },
                "payload": {
                    "filename": "/bin/echo",
                    "argv": " ".join(f"arg_{i}" for i in range(1, 9)),
                    "retval": 0,
                },
            },
        ]
    }
    monkeypatch.setenv("TRACETREE_SHIM_SCENARIO", json.dumps(scenario))
    eng = EbpfEngine(cgroup_id=7100, loader_path=shim_loader_path, check_platform=False)
    parsed = eng.run(timeout=5.0)
    assert eng.stats["corrupt_records_count"] == 0
    assert len(eng.raw_events) == 2
    assert all(ev["is_truncated"] is True for ev in eng.raw_events)
    assert len(eng.raw_events[0]["argv"]) == 511
    assert parsed["event_count"] == 2


def test_harsh_shim_fork_storm_500_processes_and_pid_reuse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    stream_path = tmp_path / "fork_storm.bin"
    ts = 1_000_000
    buf = bytearray()
    # 25 waves * 20 procs = 500 child forks + 500 exits, recycling TGIDs 20000..20019 across waves
    for wave in range(25):
        for slot in range(20):
            child_tgid = 20000 + slot
            child_start = (wave + 1) * 100_000 + slot
            ts += 1000
            buf.extend(
                encode_event(
                    TRACETREE_EVENT_FORK,
                    {"tgid": 1000, "tid": 1000, "ts_ns": ts, "start_time_ns": 1, "comm": "python3"},
                    {"child_tgid": child_tgid, "child_tid": child_tgid, "child_start_time_ns": child_start},
                )
            )
            ts += 500
            buf.extend(
                encode_event(
                    TRACETREE_EVENT_EXIT,
                    {"tgid": child_tgid, "tid": child_tgid, "ts_ns": ts, "start_time_ns": child_start, "comm": "python3"},
                    {"exit_code": 0, "signal": 0, "is_group_exit": True},
                )
            )
    stream_path.write_bytes(bytes(buf))
    monkeypatch.setenv("TRACETREE_SHIM_STREAM", str(stream_path))
    monkeypatch.setenv("TRACETREE_SHIM_SCENARIO", "{}")

    eng = EbpfEngine(
        cgroup_id=7200,
        loader_path=shim_loader_path,
        timeout=15.0,
        check_platform=False,
        attach_timeout=2.0,
    )
    parsed = eng.run(timeout=15.0)
    assert eng.stats["corrupt_records_count"] == 0
    assert eng.stats["events_decoded"] == 1000
    assert parsed["event_count"] == 1000
    # 1 parent + 500 distinct (tgid, start_time_ns) incarnations
    assert len(parsed["processes"]) == 501
    assert any("#" in k for k in parsed["processes"])
    graph = build_cascade_graph(parsed)
    assert graph["stats"]["node_count"] >= 501


def test_harsh_shim_ringbuf_overflow_lost_and_post_gap_integrity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    stream_path = tmp_path / "overflow_storm.bin"
    buf = bytearray()
    ts = 1_000_000
    buf.extend(
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 7300, "tid": 7300, "ts_ns": ts, "start_time_ns": 10, "comm": "burst"},
            {"filename": "/usr/bin/python3", "argv": "python3 burst.py"},
        )
    )
    for _ in range(300):
        ts += 100
        buf.extend(
            encode_event(
                TRACETREE_EVENT_OPENAT,
                {"tgid": 7300, "tid": 7300, "ts_ns": ts, "start_time_ns": 10, "comm": "burst"},
                {"dfd": -100, "path": "/dev/null"},
            )
        )
    ts += 1000
    buf.extend(
        encode_event(
            TRACETREE_EVENT_LOST,
            {"tgid": 7300, "tid": 7300, "ts_ns": ts, "start_time_ns": 10, "comm": "burst"},
            {"lost_count": 4096, "window_start_ns": ts - 500, "window_end_ns": ts, "reason_code": TRACETREE_LOST_RESERVE_FAIL},
        )
    )
    ts += 1000
    buf.extend(
        encode_event(
            TRACETREE_EVENT_FORK,
            {"tgid": 7300, "tid": 7300, "ts_ns": ts, "start_time_ns": 10, "comm": "burst"},
            {"child_tgid": 7301, "child_tid": 7301, "child_start_time_ns": 20},
        )
    )
    ts += 1000
    buf.extend(
        encode_event(
            TRACETREE_EVENT_EXIT,
            {"tgid": 7399, "tid": 7399, "ts_ns": ts, "start_time_ns": 99, "comm": "orphan"},
            {"exit_code": 0, "signal": 0, "is_group_exit": True},
        )
    )
    stream_path.write_bytes(bytes(buf))
    monkeypatch.setenv("TRACETREE_SHIM_STREAM", str(stream_path))
    monkeypatch.setenv("TRACETREE_SHIM_SCENARIO", "{}")

    eng = EbpfEngine(
        cgroup_id=7300,
        loader_path=shim_loader_path,
        timeout=15.0,
        check_platform=False,
        attach_timeout=2.0,
    )
    parsed = eng.run(timeout=15.0)
    assert eng.stats["corrupt_records_count"] == 0
    lost_events = [e for e in parsed["events"] if e["type"] == "lost"]
    assert len(lost_events) == 1
    assert lost_events[0]["details"]["lost_count"] > 0
    assert "after_gap_no_exec" in parsed["flags"]
    assert "after_gap_unknown_origin" in parsed["flags"]
    graph = build_cascade_graph(parsed)
    assert any(e["data"]["label"] == "telemetry_gap" and e["data"]["severity"] == 5.0 for e in graph["edges"])


def test_harsh_shim_host_noise_marker_absent_from_container_capture(
    isolated_env: Dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    shim_loader_path: str,
) -> None:
    marker_id = uuid.uuid4().hex[:12]
    proc = subprocess.run(
        [sys.executable, str(WORKLOADS_DIR / "host_noise_generator.py"), "--marker-id", marker_id, "--repeat", "2"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 0
    noise_meta = json.loads(proc.stdout.strip())
    assert marker_id in noise_meta["marker_path"]

    scenario = {
        "events": [
            {
                "event_type": TRACETREE_EVENT_EXEC,
                "header": {"tgid": 7400, "tid": 7400, "ts_ns": 1000, "start_time_ns": 1, "comm": "sh"},
                "payload": {"filename": "/bin/sh", "argv": "/bin/sh benign.sh", "retval": 0},
            }
        ]
    }
    monkeypatch.setenv("TRACETREE_SHIM_SCENARIO", json.dumps(scenario))
    eng = EbpfEngine(cgroup_id=7400, loader_path=shim_loader_path, check_platform=False)
    parsed = eng.run(timeout=5.0)
    serialized = json.dumps(parsed)
    assert marker_id not in serialized
    assert ":19999" not in serialized


def test_harsh_shim_early_exit_empty_and_error_exit(
    monkeypatch: pytest.MonkeyPatch, shim_loader_path: str
) -> None:
    monkeypatch.setenv("TRACETREE_SHIM_SCENARIO", json.dumps({"events": [], "exit_code": 0}))
    eng_ok = EbpfEngine(cgroup_id=7500, loader_path=shim_loader_path, check_platform=False)
    parsed_ok = eng_ok.run(timeout=5.0)
    assert parsed_ok["event_count"] == 0
    assert eng_ok.stats["loader_exit_code"] == 0

    monkeypatch.setenv("TRACETREE_SHIM_SCENARIO", json.dumps({"events": [], "exit_code": 1}))
    eng_err = EbpfEngine(cgroup_id=7501, loader_path=shim_loader_path, check_platform=False)
    parsed_err = eng_err.run(timeout=5.0)
    assert any("exited with error code 1" in f for f in parsed_err["flags"])


def test_pulse_loader_sigstop_and_pause_loader_never_signal_self_or_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_loader = tmp_path / "tracetree-loader"
    fake_loader.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(fake_loader, 0o755)

    proc_dir = tmp_path / "proc"
    proc_dir.mkdir()

    def _make_proc(pid: int, comm: str, argv: List[str], exe: str | None = None) -> None:
        pdir = proc_dir / str(pid)
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "comm").write_text(comm + "\n", encoding="utf-8")
        (pdir / "cmdline").write_bytes(b"\x00".join(a.encode("utf-8") for a in argv) + b"\x00")
        if exe:
            os.symlink(exe, pdir / "exe")

    self_pid = os.getpid()
    parent_pid = os.getppid()
    wrapper_pid = 999991
    real_loader_pid = 999992

    # Adversarial /proc entries: self & parent cmdlines contain --loader-path .../tracetree-loader
    _make_proc(
        self_pid,
        "tracetree-loade",
        [sys.executable, "-m", "tests.e2e.run_kali_e2e", "--loader-path", str(fake_loader)],
        exe=sys.executable,
    )
    _make_proc(
        parent_pid,
        "sudo",
        ["sudo", sys.executable, "-m", "tests.e2e.run_kali_e2e", "--loader-path", str(fake_loader)],
    )
    _make_proc(
        wrapper_pid,
        "python3",
        [sys.executable, "-m", "tests.e2e.run_kali_e2e", "--loader-path", str(fake_loader)],
        exe=sys.executable,
    )
    _make_proc(
        real_loader_pid,
        "tracetree-loade",
        [str(fake_loader), "--cgroup-id", "42"],
        exe=str(fake_loader),
    )

    sent_signals: List[tuple[int, int]] = []
    monkeypatch.setattr(os, "kill", lambda pid, sig: sent_signals.append((pid, sig)))

    stop_evt = threading.Event()
    pulsed = _pulse_loader_sigstop(
        str(fake_loader),
        stop_evt,
        proc_root=str(proc_dir),
        initial_delay_s=0.0,
        pause_s=0.0,
    )
    assert pulsed == [real_loader_pid]
    assert sent_signals == [
        (real_loader_pid, signal.SIGSTOP),
        (real_loader_pid, signal.SIGCONT),
    ]

    sent_signals.clear()
    paused = _pause_loader(
        str(fake_loader),
        stop_evt,
        proc_root=str(proc_dir),
        initial_delay_s=0.0,
        pause_s=0.0,
    )
    assert paused == [real_loader_pid]
    assert sent_signals == [
        (real_loader_pid, signal.SIGSTOP),
        (real_loader_pid, signal.SIGCONT),
    ]

    # Verify SIGCONT still runs in finally if wait raises
    sent_signals.clear()

    class _BoomEvent:
        def __init__(self) -> None:
            self.calls = 0

        def wait(self, timeout: float = 0.0) -> bool:
            self.calls += 1
            if self.calls == 1:
                return False
            raise RuntimeError("boom during pause")

    with pytest.raises(RuntimeError, match="boom during pause"):
        _pulse_loader_sigstop(
            str(fake_loader),
            _BoomEvent(),  # type: ignore[arg-type]
            proc_root=str(proc_dir),
            initial_delay_s=0.0,
            pause_s=0.1,
        )
    assert sent_signals == [
        (real_loader_pid, signal.SIGSTOP),
        (real_loader_pid, signal.SIGCONT),
    ]

    # Verify real subprocess with --loader-path .../tracetree-loader in cmdline does not SIGSTOP itself
    child_code = (
        "import os, threading\n"
        "from pathlib import Path\n"
        "from tests.e2e.run_kali_e2e import _pulse_loader_sigstop\n"
        f"proc_dir = Path({str(tmp_path / 'sub_proc')!r})\n"
        "proc_dir.mkdir(exist_ok=True)\n"
        "pdir = proc_dir / str(os.getpid())\n"
        "pdir.mkdir()\n"
        "(pdir / 'comm').write_text('python3\\n')\n"
        f"(pdir / 'cmdline').write_bytes(b'python3\\x00--loader-path\\x00{str(fake_loader).encode('utf-8').decode('utf-8')}\\x00')\n"
        f"res = _pulse_loader_sigstop({str(fake_loader)!r}, threading.Event(), proc_root=str(proc_dir), initial_delay_s=0.0, pause_s=0.0)\n"
        "assert res == [], res\n"
    )
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{PROJECT_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(PROJECT_ROOT)
    sub = subprocess.run(
        [sys.executable, "-c", child_code, "--loader-path", str(fake_loader)],
        env=env,
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert sub.returncode == 0, sub.stderr


def test_host_noise_generator_concurrent_run_until_sigterm_window() -> None:
    marker_id = uuid.uuid4().hex[:12]
    proc = subprocess.Popen(
        [
            sys.executable,
            str(WORKLOADS_DIR / "host_noise_generator.py"),
            "--marker-id",
            marker_id,
            "--run-until-sigterm",
            "--interval-s",
            "0.02",
            "--max-duration-s",
            "10.0",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        time.sleep(0.15)
        assert proc.poll() is None, "host_noise_generator exited before SIGTERM"
        proc.terminate()
        stdout, stderr = proc.communicate(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate(timeout=5)

    assert proc.returncode == 0, stderr
    meta = json.loads(stdout.strip())
    assert meta["marker_id"] == marker_id
    assert meta["iterations"] >= 2
    assert meta["stopped_by_signal"] is True
    assert not os.path.exists(meta["marker_path"])


def test_run_kali_e2e_handles_run_sandbox_empty_string_and_missing_loader(
    isolated_env: Dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    work_dir: Path = isolated_env["work_dir"]
    missing_res = _run_live(
        loader_path=str(work_dir / "nonexistent-tracetree-loader"),
        work_dir=work_dir,
        skip_overflow_sigstop=True,
        timeout=5.0,
    )
    assert missing_res["passed"] is False
    assert "Explicit --loader-path" in missing_res.get("error", "")

    fake_loader = work_dir / "tracetree-loader"
    fake_loader.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(fake_loader, 0o755)

    import sandbox.sandbox as sb_mod
    import tests.e2e.run_kali_e2e as rke_mod

    monkeypatch.setattr(rke_mod, "has_live_ebpf_env", lambda: (True, str(fake_loader)))
    monkeypatch.setattr(rke_mod, "has_docker_cascade_sandbox", lambda: (True, "ok"))
    monkeypatch.setattr(
        rke_mod,
        "check_bpftool_zero_leaks",
        lambda **_kwargs: {
            "bpftool_available": True,
            "prog_tracepoint_count": 0,
            "link_tracepoint_count": 0,
            "tracetree_progs": [],
            "tracetree_links": [],
            "leftover_containers": [],
            "leftover_gate_dirs": [],
            "errors": [],
            "clean": True,
        },
    )
    monkeypatch.setattr(sb_mod, "run_sandbox", lambda *_args, **_kwargs: "")

    def _fake_cli_subproc(cmd: List[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "--sarif" in cmd:
            sarif_file = Path(cmd[cmd.index("--sarif") + 1])
            is_mal = "--controlled-network" in cmd
            sarif_file.write_text(
                json.dumps({
                    "version": "2.1.0",
                    "runs": [{
                        "results": [
                            {"ruleId": "tracetree/verdict", "properties": {"is_malicious": is_mal}},
                            {"ruleId": "tracetree/indicator", "message": {"text": "/etc/shadow"}},
                        ]
                    }],
                }),
                encoding="utf-8",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="/etc/shadow", stderr="")

    monkeypatch.setattr(rke_mod.subprocess, "run", _fake_cli_subproc)

    report = _run_live(
        loader_path=str(fake_loader),
        work_dir=work_dir,
        skip_overflow_sigstop=True,
        timeout=5.0,
    )
    assert report["passed"] is False
    for check_key in (
        "harsh_long_argv",
        "harsh_many_args",
        "harsh_fork_storm",
        "harsh_ringbuf_overflow",
        "harsh_host_noise",
        "harsh_early_exit",
        "parity_benign_basic",
        "parity_parity_workload",
    ):
        assert report["checks"][check_key]["passed"] is False
    assert "postflight_bpftool" in report["checks"]


# =========================================================================== #
# Live Linux / Docker / eBPF Harsh Tests (auto-skipped on macOS/non-root)
# =========================================================================== #


@pytest.mark.ebpf_live
@pytest.mark.docker
def test_live_harsh_1_long_argv_and_many_args(
    live_ebpf_docker_env: Dict[str, Any], isolated_env: Dict[str, Any]
) -> None:
    from sandbox.sandbox import run_sandbox

    work_dir: Path = isolated_env["work_dir"]
    loader = live_ebpf_docker_env["loader_path"]
    validators = {
        "harsh_long_argv.py": _verify_harsh_long_argv_parsed,
        "harsh_many_args.py": _verify_harsh_many_args_parsed,
    }
    for py_name, validator in validators.items():
        sh = _stage_py_wrapper(work_dir, py_name)
        res = run_sandbox(str(sh), "shell", workspace_root=str(work_dir), engine="ebpf", loader_path=loader)
        log_path, parsed = _unpack_ebpf_sandbox_result(res)
        assert log_path and parsed and parsed.get("event_count", 0) > 0
        ok, msg = validator(parsed)
        assert ok, f"{py_name} validation failed: {msg}"


@pytest.mark.ebpf_live
@pytest.mark.docker
def test_live_harsh_2_fork_storm(
    live_ebpf_docker_env: Dict[str, Any], isolated_env: Dict[str, Any]
) -> None:
    from sandbox.sandbox import run_sandbox

    work_dir: Path = isolated_env["work_dir"]
    loader = live_ebpf_docker_env["loader_path"]
    sh = _stage_py_wrapper(work_dir, "harsh_fork_storm.py")
    res = run_sandbox(str(sh), "shell", workspace_root=str(work_dir), engine="ebpf", loader_path=loader)
    log_path, parsed = _unpack_ebpf_sandbox_result(res)
    assert log_path and parsed
    ok, msg = _verify_harsh_fork_storm_parsed(parsed)
    assert ok, f"harsh_fork_storm validation failed: {msg}"


@pytest.mark.ebpf_live
@pytest.mark.docker
def test_live_harsh_3_ringbuf_overflow(
    live_ebpf_docker_env: Dict[str, Any], isolated_env: Dict[str, Any]
) -> None:
    from sandbox.sandbox import run_sandbox

    work_dir: Path = isolated_env["work_dir"]
    loader = live_ebpf_docker_env["loader_path"]
    sh = _stage_py_wrapper(work_dir, "harsh_ringbuf_overflow.py")

    stop_evt = threading.Event()
    t = threading.Thread(target=_pause_loader, args=(loader, stop_evt), daemon=True)
    t.start()
    try:
        res = run_sandbox(str(sh), "shell", workspace_root=str(work_dir), engine="ebpf", loader_path=loader)
    finally:
        stop_evt.set()
        t.join(timeout=2.0)

    log_path, parsed = _unpack_ebpf_sandbox_result(res)
    assert log_path and parsed
    lost = [e for e in parsed.get("events", []) if e.get("type") == "lost"]
    assert len(lost) >= 1
    assert any(e.get("details", {}).get("lost_count", 0) > 0 for e in lost)


@pytest.mark.ebpf_live
@pytest.mark.docker
def test_live_harsh_4_parallel_host_noise_isolation(
    live_ebpf_docker_env: Dict[str, Any], isolated_env: Dict[str, Any]
) -> None:
    from sandbox.sandbox import run_sandbox

    work_dir: Path = isolated_env["work_dir"]
    loader = live_ebpf_docker_env["loader_path"]
    benign = work_dir / "benign_basic.sh"
    shutil.copy2(WORKLOADS_DIR / "benign_basic.sh", benign)
    os.chmod(benign, 0o755)

    marker_id = uuid.uuid4().hex[:10]
    noise = subprocess.Popen(
        [
            sys.executable,
            str(WORKLOADS_DIR / "host_noise_generator.py"),
            "--marker-id",
            marker_id,
            "--run-until-sigterm",
            "--interval-s",
            "0.05",
            "--max-duration-s",
            "60.0",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    was_running = False
    noise_out = ""
    try:
        res = run_sandbox(str(benign), "shell", workspace_root=str(work_dir), engine="ebpf", loader_path=loader)
        was_running = noise.poll() is None
    finally:
        if noise.poll() is None:
            noise.terminate()
        try:
            noise_out, _ = noise.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            noise.kill()
            noise_out, _ = noise.communicate(timeout=5)

    log_path, parsed = _unpack_ebpf_sandbox_result(res)
    noise_meta = json.loads(noise_out.strip())
    assert was_running is True
    assert noise_meta["iterations"] >= 1
    assert not os.path.exists(noise_meta["marker_path"])
    assert log_path and parsed and parsed.get("event_count", 0) > 0
    serialized = json.dumps(parsed)
    assert marker_id not in serialized
    assert ":19999" not in serialized


@pytest.mark.ebpf_live
@pytest.mark.docker
def test_live_harsh_5_early_exit_zero_leaks(
    live_ebpf_docker_env: Dict[str, Any], isolated_env: Dict[str, Any]
) -> None:
    from sandbox.sandbox import run_sandbox

    work_dir: Path = isolated_env["work_dir"]
    loader = live_ebpf_docker_env["loader_path"]
    early = work_dir / "harsh_early_exit.sh"
    shutil.copy2(WORKLOADS_DIR / "harsh_early_exit.sh", early)
    os.chmod(early, 0o755)

    res = run_sandbox(str(early), "shell", workspace_root=str(work_dir), engine="ebpf", loader_path=loader)
    early_log, early_parsed = _unpack_ebpf_sandbox_result(res)
    assert isinstance(res, tuple) and len(res) == 2
    assert early_log and isinstance(early_parsed, dict)
    assert_zero_ebpf_leaks()


@pytest.mark.ebpf_live
@pytest.mark.docker
def test_live_harsh_6_malicious_cascade_cli_end_to_end(
    live_ebpf_docker_env: Dict[str, Any], isolated_env: Dict[str, Any]
) -> None:
    clear_model_cache()
    try:
        work_dir: Path = isolated_env["work_dir"]
        loader = live_ebpf_docker_env["loader_path"]
        mal_sh = work_dir / "malicious_live.sh"
        mal_sh.write_text(
            "#!/usr/bin/env bash\n"
            "python3 -c \"open('/etc/shadow','rb').read(8)\" 2>/dev/null || true\n"
            "python3 -c \"import socket; s=socket.socket(); s.settimeout(0.3); s.connect(('169.254.169.254',80))\" 2>/dev/null || true\n",
            encoding="utf-8",
        )
        os.chmod(mal_sh, 0o755)
        sarif_out = work_dir / "live_mal.sarif.json"
        proc = run_cli_subprocess(
            [
                "analyze",
                str(mal_sh),
                "--type",
                "shell",
                "--engine",
                "ebpf",
                "--controlled-network",
                "--loader-path",
                loader,
                "--sarif",
                str(sarif_out),
            ],
            env=isolated_env["env"],
            cwd=work_dir,
            timeout=90.0,
        )
        assert proc.returncode == 0
        assert sarif_out.is_file()
        sarif_text = sarif_out.read_text(encoding="utf-8")
        sarif_doc = json.loads(sarif_text)
        sarif_results = sarif_doc.get("runs", [{}])[0].get("results", [])
        verdict_entries = [r for r in sarif_results if r.get("ruleId") == "tracetree/verdict"]
        assert verdict_entries, f"Missing tracetree/verdict in SARIF: {sarif_results}"
        assert verdict_entries[0].get("properties", {}).get("is_malicious") is True
        assert len(sarif_results) >= 2

        ebpf_log_file = work_dir / "logs" / f"{mal_sh.name}_shell_ebpf.json"
        log_text = ebpf_log_file.read_text(encoding="utf-8") if ebpf_log_file.is_file() else ""
        combined = proc.stdout + "\n" + sarif_text + "\n" + log_text
        assert ("/etc/shadow" in combined) or ("169.254.169.254" in combined)
        assert_zero_ebpf_leaks()
    finally:
        clear_model_cache()
