#!/usr/bin/env python3
"""
Standalone Kali E2E, Harsh Capture, strace Parity, and Zero-Leak Runner.

Intended for direct invocation on `kali-spike:~/tt-run` (Linux + root + BTF + Docker),
and supports `--dry-run` on macOS/offline hosts to validate workload manifests,
command construction, parity comparator, and JSON report schema.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from tests.e2e.conftest import (
    WORKLOADS_DIR,
    check_bpftool_zero_leaks,
    find_loader_path,
    has_docker_cascade_sandbox,
    has_live_ebpf_env,
)
from tests.e2e.parity import compare_strace_vs_ebpf, format_parity_report

REQUIRED_WORKLOADS = [
    "benign_basic.sh",
    "parity_workload.py",
    "harsh_long_argv.py",
    "harsh_many_args.py",
    "harsh_fork_storm.py",
    "harsh_ringbuf_overflow.py",
    "harsh_early_exit.sh",
    "host_noise_generator.py",
]

_WRAPPER_BIN_NAMES = {
    "python",
    "python3",
    "pytest",
    "sudo",
    "sh",
    "bash",
    "zsh",
    "dash",
    "env",
    "pgrep",
}


def _verify_workloads_manifest() -> Dict[str, Any]:
    missing: List[str] = []
    present: Dict[str, str] = {}
    for name in REQUIRED_WORKLOADS:
        path = WORKLOADS_DIR / name
        if not path.is_file():
            missing.append(name)
        else:
            present[name] = str(path)
    return {
        "valid": len(missing) == 0,
        "missing": missing,
        "present": present,
    }


def _build_execution_plan(loader_path: str, work_dir: Path) -> List[Dict[str, Any]]:
    cli_py = str(PROJECT_ROOT / "cli.py")
    return [
        {
            "step": "preflight_bpftool_zero_leak",
            "commands": [
                "bpftool -j prog show",
                "bpftool -j link show",
                "bpftool prog show | grep -c tracepoint",
                "bpftool link show | grep -c tracepoint",
            ],
        },
        {
            "step": "tier3_benign_cli_ebpf",
            "command": [
                sys.executable,
                cli_py,
                "analyze",
                str(work_dir / "benign_basic.sh"),
                "--type",
                "shell",
                "--engine",
                "ebpf",
                "--loader-path",
                loader_path,
            ],
        },
        {
            "step": "tier3_malicious_cli_ebpf",
            "command": [
                sys.executable,
                cli_py,
                "analyze",
                str(work_dir / "malicious_cascade.sh"),
                "--type",
                "shell",
                "--engine",
                "ebpf",
                "--controlled-network",
                "--loader-path",
                loader_path,
            ],
        },
        {
            "step": "harsh_long_argv",
            "workload": "harsh_long_argv.py",
            "engine": "ebpf",
        },
        {
            "step": "harsh_many_args",
            "workload": "harsh_many_args.py",
            "engine": "ebpf",
        },
        {
            "step": "harsh_fork_storm",
            "workload": "harsh_fork_storm.py",
            "engine": "ebpf",
        },
        {
            "step": "harsh_ringbuf_overflow",
            "workload": "harsh_ringbuf_overflow.py",
            "engine": "ebpf",
        },
        {
            "step": "harsh_host_noise",
            "workload": "benign_basic.sh + host_noise_generator.py",
            "engine": "ebpf",
        },
        {
            "step": "harsh_early_exit",
            "workload": "harsh_early_exit.sh",
            "engine": "ebpf",
        },
        {
            "step": "strace_parity_benign_basic",
            "workload": "benign_basic.sh",
            "engines": ["strace", "ebpf"],
        },
        {
            "step": "strace_parity_workload",
            "workload": "parity_workload.py",
            "engines": ["strace", "ebpf"],
        },
        {
            "step": "postflight_bpftool_zero_leak",
            "commands": [
                "bpftool -j prog show",
                "bpftool -j link show",
                "bpftool prog show | grep -c tracepoint",
                "bpftool link show | grep -c tracepoint",
            ],
        },
    ]


def _stage_shell_wrapper_for_python(staging_dir: Path, py_workload: Path, name: str) -> Path:
    """Wrap a Python workload inside a self-contained shell script inside work_dir."""
    wrapper = staging_dir / name
    body = py_workload.read_text(encoding="utf-8")
    wrapper.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "python3 - <<'PY_EOF'\n"
        f"{body}\n"
        "PY_EOF\n",
        encoding="utf-8",
    )
    os.chmod(wrapper, 0o755)
    return wrapper


def _run_dry_run(loader_path: str, work_dir: Path) -> Dict[str, Any]:
    manifest = _verify_workloads_manifest()
    plan = _build_execution_plan(loader_path, work_dir)
    sample_parity = compare_strace_vs_ebpf(
        {
            "processes": {"10": {"command": "sh"}},
            "parent_map": {},
            "events": [
                {"pid": "10", "type": "execve", "target": "/bin/echo", "severity": 0.0, "details": {}},
                {"pid": "10", "type": "openat", "target": "/etc/passwd", "severity": 8.0, "details": {"sensitive": True}},
                {"pid": "10", "type": "connect", "target": "127.0.0.1:18080", "severity": 8.0, "details": {}},
            ],
            "flags": [],
            "network_destinations": [{"ip": "127.0.0.1", "port": "18080", "category": "suspicious"}],
            "total_severity_score": 16.0,
        },
        {
            "processes": {"20": {"command": "echo"}},
            "parent_map": {},
            "events": [
                {"pid": "20", "type": "execve", "target": "/bin/echo", "severity": 0.0, "phase": "post_exec", "details": {}},
                {"pid": "20", "type": "openat", "target": "/etc/passwd", "severity": 8.0, "phase": "post_exec", "details": {"sensitive": True, "retval": None, "attempt": True}},
                {"pid": "20", "type": "connect", "target": "127.0.0.1:18080", "severity": 0.0, "phase": "post_exec", "details": {"retval": None, "attempt": True}},
            ],
            "flags": [],
            "network_destinations": ["127.0.0.1:18080"],
            "total_severity_score": 8.0,
        },
        strace_verdict=(False, 10.0),
        ebpf_verdict=(False, 10.0),
    )
    _ = format_parity_report(sample_parity, fmt="markdown")
    ok = manifest["valid"] and len(plan) == 12
    return {
        "mode": "dry_run",
        "classification": "BUILT",
        "loader_path": loader_path,
        "work_dir": str(work_dir),
        "manifest": manifest,
        "planned_steps": plan,
        "parity_schema_check": {
            "verdict_match": sample_parity["verdict_match"],
            "documented_deltas_count": len(sample_parity["documented_deltas"]),
        },
        "passed": ok,
    }


def _is_wrapper_name(name: str) -> bool:
    base = os.path.basename(name or "").lower()
    if not base:
        return False
    return base in _WRAPPER_BIN_NAMES or base.startswith("python") or base.startswith("pytest")


def _matches_loader_process(
    pid: int,
    comm: str,
    argv0: str,
    exe_path: str,
    loader_path: str,
    excluded_pids: Set[int],
) -> bool:
    if pid <= 1 or pid in excluded_pids:
        return False
    if _is_wrapper_name(comm) or _is_wrapper_name(argv0) or _is_wrapper_name(exe_path):
        return False

    target_name = os.path.basename(loader_path)
    if not target_name:
        return False
    target_comm_prefix = target_name[:15].lower()
    has_dir = os.path.sep in loader_path or (os.path.altsep is not None and os.path.altsep in loader_path)
    resolved_target = (
        os.path.realpath(loader_path)
        if os.path.exists(loader_path)
        else (os.path.abspath(loader_path) if has_dir else "")
    )

    if exe_path:
        exe_real = os.path.realpath(exe_path)
        if has_dir:
            return exe_path == loader_path or (bool(resolved_target) and exe_real == resolved_target)
        return os.path.basename(exe_path) == target_name

    if not argv0:
        return False

    argv0_matches = False
    if has_dir:
        argv0_matches = argv0 == loader_path or (
            os.path.exists(argv0) and bool(resolved_target) and os.path.realpath(argv0) == resolved_target
        )
    else:
        argv0_matches = os.path.basename(argv0) == target_name

    if not argv0_matches:
        return False

    if comm:
        comm_base = os.path.basename(comm).lower()
        if comm_base not in (target_name.lower(), target_comm_prefix):
            return False

    return True


def _find_loader_pids(loader_path: str, proc_root: str = "/proc") -> List[int]:
    """
    Locate running loader process PIDs without matching runner/sudo/pytest cmdlines.

    Prefers Linux `/proc/<pid>/{comm,cmdline,exe}` and falls back to `ps -eo pid=,comm=,args=`
    when `/proc` is unavailable.
    """
    excluded_pids: Set[int] = {os.getpid(), os.getppid()}
    matched: List[int] = []

    if os.path.isdir(proc_root):
        try:
            entries = os.listdir(proc_root)
        except OSError:
            entries = []
        for entry in entries:
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid <= 1 or pid in excluded_pids:
                continue
            pdir = os.path.join(proc_root, entry)
            comm = ""
            argv0 = ""
            exe_path = ""
            try:
                comm_file = os.path.join(pdir, "comm")
                if os.path.isfile(comm_file):
                    comm = Path(comm_file).read_text(encoding="utf-8", errors="replace").strip()
                cmd_file = os.path.join(pdir, "cmdline")
                if os.path.isfile(cmd_file):
                    raw_cmd = Path(cmd_file).read_bytes()
                    parts = [p.decode("utf-8", errors="replace") for p in raw_cmd.split(b"\x00") if p]
                    if parts:
                        argv0 = parts[0]
                exe_link = os.path.join(pdir, "exe")
                if os.path.islink(exe_link):
                    exe_path = os.readlink(exe_link)
            except OSError:
                continue
            if _matches_loader_process(pid, comm, argv0, exe_path, loader_path, excluded_pids):
                matched.append(pid)
        return sorted(set(matched))

    try:
        ps = subprocess.run(
            ["ps", "-eo", "pid=,args="],
            capture_output=True,
            text=True,
            timeout=3,
        )
        if ps.returncode == 0:
            for line in ps.stdout.splitlines():
                stripped = line.strip()
                if not stripped:
                    continue
                parts = stripped.split(None, 1)
                if len(parts) < 2 or not parts[0].isdigit():
                    continue
                pid = int(parts[0])
                args_str = parts[1]
                try:
                    tokens = shlex.split(args_str)
                except ValueError:
                    tokens = args_str.split()
                argv0 = tokens[0] if tokens else ""
                if _matches_loader_process(pid, "", argv0, "", loader_path, excluded_pids):
                    matched.append(pid)
    except Exception:
        pass

    return sorted(set(matched))


def _pulse_loader_sigstop(
    loader_path: str,
    stop_event: threading.Event,
    proc_root: str = "/proc",
    initial_delay_s: float = 0.4,
    pause_s: float = 0.35,
) -> List[int]:
    """Briefly pause only the actual loader binary to induce ringbuf LOST events."""
    if stop_event.wait(timeout=initial_delay_s):
        return []

    pids = _find_loader_pids(loader_path, proc_root=proc_root)
    if not pids:
        return []

    stopped_pids: List[int] = []
    try:
        for pid in pids:
            try:
                os.kill(pid, signal.SIGSTOP)
                stopped_pids.append(pid)
            except OSError:
                pass
        if stopped_pids:
            stop_event.wait(timeout=pause_s)
    finally:
        for pid in stopped_pids:
            try:
                os.kill(pid, signal.SIGCONT)
            except OSError:
                pass
    return stopped_pids


def _unpack_ebpf_sandbox_result(res: Any) -> Tuple[str, Dict[str, Any]]:
    """Safely normalize `run_sandbox(..., engine='ebpf')` returns without ValueError."""
    if isinstance(res, tuple) and len(res) == 2:
        log_path, parsed = res
        return str(log_path or ""), (parsed if isinstance(parsed, dict) else {})
    return "", {}


def _resolve_live_loader_path(loader_path: str) -> str:
    """Resolve loader path for live execution; fail if an explicit path is invalid."""
    if loader_path and loader_path != "tracetree-loader":
        if not (os.path.isfile(loader_path) and os.access(loader_path, os.X_OK)):
            raise FileNotFoundError(
                f"Explicit --loader-path does not exist or is not executable: {loader_path}"
            )
        return loader_path

    found = find_loader_path()
    if not found:
        raise FileNotFoundError(
            "Executable tracetree-loader not found on PATH or standard build locations."
        )
    return found


def _verify_harsh_long_argv_parsed(parsed: Dict[str, Any]) -> Tuple[bool, str]:
    exec_evts = [
        e for e in parsed.get("events", [])
        if e.get("type") == "execve" and e.get("phase") != "pre_exec"
    ]
    if not exec_evts:
        return False, "no post_exec execve events captured"
    echo_evts = [
        e for e in exec_evts
        if e.get("target") == "/bin/echo" and "AAAA" in str(e.get("details", {}).get("argv", ""))
    ]
    if not echo_evts:
        return False, "long-argv /bin/echo execve event missing"
    for ev in exec_evts:
        argv = str(ev.get("details", {}).get("argv", ""))
        target = str(ev.get("target", ""))
        if len(argv) > 511:
            return False, f"execve argv exceeded 511 bytes: {len(argv)}"
        if len(target) > 255:
            return False, f"execve target exceeded 255 bytes: {len(target)}"
    long_echo_argv = str(echo_evts[0].get("details", {}).get("argv", ""))
    if len(long_echo_argv) != 511:
        return False, f"expected 511-byte truncated echo argv, got {len(long_echo_argv)}"
    nested_evts = [e for e in exec_evts if "tt_long_" in str(e.get("target", ""))]
    if not nested_evts or len(str(nested_evts[0].get("target", ""))) != 255:
        return False, "expected 255-byte truncated nested script path execve"
    if any("stream framing warning" in str(f) for f in parsed.get("flags", [])):
        return False, "unexpected stream framing warning"
    return True, "ok"


def _verify_harsh_many_args_parsed(parsed: Dict[str, Any]) -> Tuple[bool, str]:
    exec_evts = [
        e for e in parsed.get("events", [])
        if e.get("type") == "execve" and e.get("phase") != "pre_exec"
    ]
    echo_evts = [
        e for e in exec_evts
        if e.get("target") == "/bin/echo" and "arg_01_" in str(e.get("details", {}).get("argv", ""))
    ]
    if not echo_evts:
        return False, "many-args /bin/echo execve event missing"
    argv = str(echo_evts[0].get("details", {}).get("argv", ""))
    tokens = argv.split()
    if len(tokens) != 8 or "arg_07_" not in argv or "arg_08_" in argv:
        return False, f"8-arg truncation boundary violated: tokens={len(tokens)}"
    if any("stream framing warning" in str(f) for f in parsed.get("flags", [])):
        return False, "unexpected stream framing warning"
    return True, "ok"


def _verify_harsh_fork_storm_parsed(parsed: Dict[str, Any]) -> Tuple[bool, str]:
    event_count = int(parsed.get("event_count", 0))
    fork_count = sum(1 for e in parsed.get("events", []) if e.get("type") == "fork")
    proc_count = len(parsed.get("processes", {}))
    if event_count < 200 or fork_count < 200 or proc_count < 200:
        return (
            False,
            f"fork storm counts too low: event_count={event_count}, fork_count={fork_count}, processes={proc_count}",
        )
    if any("stream framing warning" in str(f) for f in parsed.get("flags", [])):
        return False, "unexpected stream framing warning"
    return True, "ok"


def _run_live(
    loader_path: str,
    work_dir: Path,
    skip_overflow_sigstop: bool,
    timeout: float,
) -> Dict[str, Any]:
    try:
        resolved_loader = _resolve_live_loader_path(loader_path)
    except FileNotFoundError as exc:
        return {
            "mode": "live",
            "classification": "OBSERVED",
            "loader_path": loader_path,
            "work_dir": str(work_dir),
            "checks": {},
            "error": str(exc),
            "passed": False,
        }

    ebpf_ok, ebpf_info = has_live_ebpf_env()
    if not ebpf_ok:
        raise RuntimeError(f"Live eBPF environment check failed: {ebpf_info}")
    docker_ok, docker_info = has_docker_cascade_sandbox()
    if not docker_ok:
        raise RuntimeError(f"Live Docker environment check failed: {docker_info}")

    from graph.builder import build_cascade_graph
    from ml.detector import detect_anomaly
    from monitor.parser import parse_strace_log
    from sandbox.sandbox import run_sandbox

    results: Dict[str, Any] = {
        "mode": "live",
        "classification": "OBSERVED",
        "loader_path": resolved_loader,
        "work_dir": str(work_dir),
        "checks": {},
        "passed": True,
    }

    preflight = check_bpftool_zero_leaks()
    results["checks"]["preflight_bpftool"] = preflight
    if not preflight["clean"]:
        results["passed"] = False
        return results

    staging_dir = work_dir / f"tt_kali_e2e_{uuid.uuid4().hex[:8]}"
    staging_dir.mkdir(parents=True, exist_ok=True)
    orig_cwd = Path.cwd()
    os.chdir(work_dir)
    try:
        # Stage shell workloads inside work_dir
        benign_sh = staging_dir / "benign_basic.sh"
        shutil.copy2(WORKLOADS_DIR / "benign_basic.sh", benign_sh)
        os.chmod(benign_sh, 0o755)

        malicious_sh = staging_dir / "malicious_cascade.sh"
        malicious_sh.write_text(
            "#!/usr/bin/env bash\n"
            "python3 - <<'PY'\n"
            "import ctypes, socket\n"
            "try:\n"
            "    open('/etc/shadow', 'rb').read(16)\n"
            "except Exception:\n"
            "    pass\n"
            "for host, port in [('169.254.169.254', 80), ('203.0.113.5', 4444)]:\n"
            "    s = socket.socket()\n"
            "    s.settimeout(0.3)\n"
            "    try:\n"
            "        s.connect((host, port))\n"
            "    except Exception:\n"
            "        pass\n"
            "    s.close()\n"
            "try:\n"
            "    libc = ctypes.CDLL('libc.so.6')\n"
            "    libc.ptrace(0, 0, 0, 0)\n"
            "except Exception:\n"
            "    pass\n"
            "PY\n",
            encoding="utf-8",
        )
        os.chmod(malicious_sh, 0o755)

        # Tier 3 CLI benign + malicious runs
        cli_py = str(PROJECT_ROOT / "cli.py")
        for label, target_sh, extra, expect_mal in (
            ("tier3_benign_cli", benign_sh, [], False),
            ("tier3_malicious_cli", malicious_sh, ["--controlled-network"], True),
        ):
            sarif_out = staging_dir / f"{label}.sarif.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    cli_py,
                    "analyze",
                    str(target_sh),
                    "--type",
                    "shell",
                    "--engine",
                    "ebpf",
                    "--loader-path",
                    resolved_loader,
                    "--sarif",
                    str(sarif_out),
                    *extra,
                ],
                cwd=str(work_dir),
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            sarif_verdict_mal: Optional[bool] = None
            sarif_results_count = 0
            if sarif_out.is_file():
                sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
                sarif_results = sarif_doc.get("runs", [{}])[0].get("results", [])
                sarif_results_count = len(sarif_results)
                verdict_entries = [r for r in sarif_results if r.get("ruleId") == "tracetree/verdict"]
                if verdict_entries:
                    sarif_verdict_mal = verdict_entries[0].get("properties", {}).get("is_malicious")

            leak_cli = check_bpftool_zero_leaks()
            cli_ok = (
                proc.returncode == 0
                and sarif_out.is_file()
                and sarif_verdict_mal is expect_mal
                and leak_cli["clean"]
            )
            if expect_mal:
                ebpf_log_file = work_dir / "logs" / f"{target_sh.name}_shell_ebpf.json"
                log_text = ebpf_log_file.read_text(encoding="utf-8") if ebpf_log_file.is_file() else ""
                combined_evidence = proc.stdout + "\n" + sarif_out.read_text(encoding="utf-8") + "\n" + log_text
                has_indicators = ("/etc/shadow" in combined_evidence) or ("169.254.169.254" in combined_evidence)
                cli_ok = cli_ok and has_indicators and sarif_results_count >= 2

            results["checks"][label] = {
                "returncode": proc.returncode,
                "sarif_exists": sarif_out.is_file(),
                "sarif_is_malicious": sarif_verdict_mal,
                "sarif_results_count": sarif_results_count,
                "leak_check": leak_cli,
                "passed": cli_ok,
            }
            if not cli_ok:
                results["passed"] = False

        # Harsh 1a/1b/2 via run_sandbox
        harsh_specs = [
            ("harsh_long_argv", WORKLOADS_DIR / "harsh_long_argv.py", _verify_harsh_long_argv_parsed),
            ("harsh_many_args", WORKLOADS_DIR / "harsh_many_args.py", _verify_harsh_many_args_parsed),
            ("harsh_fork_storm", WORKLOADS_DIR / "harsh_fork_storm.py", _verify_harsh_fork_storm_parsed),
        ]
        for hname, hpy, validator in harsh_specs:
            hsh = _stage_shell_wrapper_for_python(staging_dir, hpy, f"{hname}.sh")
            res = run_sandbox(
                str(hsh),
                "shell",
                workspace_root=str(work_dir),
                engine="ebpf",
                loader_path=resolved_loader,
            )
            log_path, parsed = _unpack_ebpf_sandbox_result(res)
            leak = check_bpftool_zero_leaks()
            if parsed and parsed.get("event_count", 0) > 0:
                val_ok, val_msg = validator(parsed)
            else:
                val_ok, val_msg = False, "empty or invalid run_sandbox response"
            ok = bool(log_path and val_ok and leak["clean"])
            results["checks"][hname] = {
                "log_path": log_path,
                "event_count": parsed.get("event_count", 0),
                "process_count": len(parsed.get("processes", {})),
                "validation": val_msg,
                "leak_check": leak,
                "passed": ok,
            }
            if not ok:
                results["passed"] = False

        # Harsh 3: Ringbuf overflow
        ov_sh = _stage_shell_wrapper_for_python(
            staging_dir, WORKLOADS_DIR / "harsh_ringbuf_overflow.py", "harsh_overflow.sh"
        )
        stop_pulse = threading.Event()
        pulse_thread = None
        if not skip_overflow_sigstop:
            pulse_thread = threading.Thread(
                target=_pulse_loader_sigstop,
                args=(resolved_loader, stop_pulse),
                daemon=True,
            )
            pulse_thread.start()
        try:
            ov_res = run_sandbox(
                str(ov_sh),
                "shell",
                workspace_root=str(work_dir),
                engine="ebpf",
                loader_path=resolved_loader,
            )
        finally:
            stop_pulse.set()
            if pulse_thread is not None:
                pulse_thread.join(timeout=2.0)

        log_path_ov, parsed_ov = _unpack_ebpf_sandbox_result(ov_res)
        leak_ov = check_bpftool_zero_leaks()
        lost_events = [e for e in parsed_ov.get("events", []) if e.get("type") == "lost"]
        ov_ok = bool(
            log_path_ov
            and parsed_ov
            and leak_ov["clean"]
            and len(lost_events) >= 1
            and any(e.get("details", {}).get("lost_count", 0) > 0 for e in lost_events)
        )
        results["checks"]["harsh_ringbuf_overflow"] = {
            "log_path": log_path_ov,
            "lost_event_count": len(lost_events),
            "event_count": parsed_ov.get("event_count", 0),
            "leak_check": leak_ov,
            "passed": ov_ok,
        }
        if not ov_ok:
            results["passed"] = False

        # Harsh 4: Parallel host noise isolation (concurrent across full run_sandbox window)
        marker_id = uuid.uuid4().hex[:10]
        noise_proc = subprocess.Popen(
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
        was_running_during_capture = False
        noise_out = ""
        try:
            noise_res = run_sandbox(
                str(benign_sh),
                "shell",
                workspace_root=str(work_dir),
                engine="ebpf",
                loader_path=resolved_loader,
            )
            was_running_during_capture = noise_proc.poll() is None
        finally:
            if noise_proc.poll() is None:
                noise_proc.terminate()
            try:
                noise_out, _ = noise_proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                noise_proc.kill()
                noise_out, _ = noise_proc.communicate(timeout=5)

        log_path_noise, parsed_noise = _unpack_ebpf_sandbox_result(noise_res)
        noise_meta: Dict[str, Any] = {}
        try:
            noise_meta = json.loads(noise_out.strip()) if noise_out.strip() else {}
        except json.JSONDecodeError:
            noise_meta = {}
        noise_iterations = int(noise_meta.get("iterations", 0))
        marker_path = noise_meta.get("marker_path", f"/tmp/tt_host_noise_marker_{marker_id}")
        marker_cleaned = not os.path.exists(marker_path)
        noise_events_json = json.dumps(parsed_noise)
        isolated = (
            bool(log_path_noise)
            and parsed_noise.get("event_count", 0) > 0
            and noise_iterations >= 1
            and marker_cleaned
            and (marker_id not in noise_events_json)
            and (":19999" not in noise_events_json)
        )
        leak_noise = check_bpftool_zero_leaks()
        noise_ok = bool(isolated and leak_noise["clean"])
        results["checks"]["harsh_host_noise"] = {
            "marker_id": marker_id,
            "host_noise_stdout": noise_out.strip(),
            "noise_iterations": noise_iterations,
            "concurrent_with_capture": was_running_during_capture,
            "marker_cleaned": marker_cleaned,
            "isolated": isolated,
            "leak_check": leak_noise,
            "passed": noise_ok,
        }
        if not noise_ok:
            results["passed"] = False

        # Harsh 5: Early exit cleanup
        early_sh = staging_dir / "harsh_early_exit.sh"
        shutil.copy2(WORKLOADS_DIR / "harsh_early_exit.sh", early_sh)
        os.chmod(early_sh, 0o755)
        early_res = run_sandbox(
            str(early_sh),
            "shell",
            workspace_root=str(work_dir),
            engine="ebpf",
            loader_path=resolved_loader,
        )
        early_log, early_parsed = _unpack_ebpf_sandbox_result(early_res)
        leak_early = check_bpftool_zero_leaks()
        early_ok = bool(
            isinstance(early_res, tuple)
            and len(early_res) == 2
            and early_log
            and isinstance(early_res[1], dict)
            and leak_early["clean"]
        )
        results["checks"]["harsh_early_exit"] = {
            "result_type": type(early_res).__name__,
            "log_path": early_log,
            "event_count": early_parsed.get("event_count", 0),
            "leak_check": leak_early,
            "passed": early_ok,
        }
        if not early_ok:
            results["passed"] = False

        # Parity comparisons: benign_basic.sh and parity_workload.py
        parity_sh = _stage_shell_wrapper_for_python(
            staging_dir, WORKLOADS_DIR / "parity_workload.py", "parity_workload.sh"
        )
        for pname, pscript in (("benign_basic", benign_sh), ("parity_workload", parity_sh)):
            strace_log = run_sandbox(
                str(pscript),
                "shell",
                workspace_root=str(work_dir),
                engine="strace",
            )
            strace_ok = isinstance(strace_log, str) and bool(strace_log) and Path(strace_log).is_file()
            strace_parsed = parse_strace_log(strace_log) if strace_ok else {}
            strace_graph = build_cascade_graph(strace_parsed) if strace_parsed else {"nodes": [], "edges": [], "stats": {}}
            strace_verdict = detect_anomaly(strace_graph, strace_parsed) if strace_parsed else None

            ebpf_res = run_sandbox(
                str(pscript),
                "shell",
                workspace_root=str(work_dir),
                engine="ebpf",
                loader_path=resolved_loader,
            )
            ebpf_log, ebpf_parsed = _unpack_ebpf_sandbox_result(ebpf_res)
            ebpf_ok = bool(ebpf_log and ebpf_parsed and ebpf_parsed.get("event_count", 0) > 0)
            ebpf_graph = build_cascade_graph(ebpf_parsed) if ebpf_ok else {"nodes": [], "edges": [], "stats": {}}
            ebpf_verdict = detect_anomaly(ebpf_graph, ebpf_parsed) if ebpf_ok else None

            parity_rep = compare_strace_vs_ebpf(
                strace_parsed,
                ebpf_parsed,
                strace_verdict=strace_verdict,
                ebpf_verdict=ebpf_verdict,
            )
            recall_exec = parity_rep["shared_sets"]["execve_basenames"]["recall_ebpf_over_strace"]
            parity_ok = (
                strace_ok
                and ebpf_ok
                and parity_rep.get("verdict_match") is True
                and recall_exec == 1.0
            )
            if pname == "parity_workload":
                sens_inter = parity_rep["shared_sets"]["sensitive_paths"]["intersection"]
                conn_inter = parity_rep["shared_sets"]["connect_endpoints"]["intersection"]
                parity_ok = parity_ok and ("/etc/passwd" in sens_inter) and (len(conn_inter) >= 1)

            parity_rep["passed"] = parity_ok
            parity_rep["strace_log"] = strace_log if isinstance(strace_log, str) else ""
            parity_rep["ebpf_log"] = ebpf_log
            results["checks"][f"parity_{pname}"] = parity_rep
            if not parity_ok:
                results["passed"] = False
    finally:
        os.chdir(orig_cwd)
        shutil.rmtree(staging_dir, ignore_errors=True)

    postflight = check_bpftool_zero_leaks()
    results["checks"]["postflight_bpftool"] = postflight
    if not postflight["clean"]:
        results["passed"] = False
    return results


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="TraceTree Kali E2E & Harsh Capture Runner")
    parser.add_argument("--loader-path", default="tracetree-loader")
    parser.add_argument("--work-dir", default=str(Path.cwd()))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--skip-overflow-sigstop", action="store_true")
    parser.add_argument("--output-json", default=None)
    parser.add_argument("--timeout", type=float, default=120.0)
    args = parser.parse_args(argv)

    work_dir = Path(args.work_dir).resolve()
    if args.dry_run:
        report = _run_dry_run(args.loader_path, work_dir)
    else:
        report = _run_live(
            loader_path=args.loader_path,
            work_dir=work_dir,
            skip_overflow_sigstop=args.skip_overflow_sigstop,
            timeout=args.timeout,
        )

    rendered = json.dumps(report, indent=2, default=str)
    if args.output_json:
        out_path = Path(args.output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    print(rendered)
    return 0 if report.get("passed") else 1


if __name__ == "__main__":
    sys.exit(main())
