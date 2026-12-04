"""
Shared fixtures, marker registration, capability detection, and zero-leak helpers
for TraceTree E2E, Harsh Capture, and strace parity tests.
"""

from __future__ import annotations

import glob
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
E2E_DIR = Path(__file__).resolve().parent
WORKLOADS_DIR = E2E_DIR / "workloads"
LOADER_SHIM_PATH = E2E_DIR / "loader_shim.py"

TRCE_MAGIC = 0x54524345  # "TRCE" little-endian

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def pytest_configure(config: pytest.Config) -> None:
    """Register E2E markers dynamically to satisfy pyproject.toml --strict-markers."""
    markers = [
        "e2e: opaque-box end-to-end tests (offline shim or live)",
        "docker: tests requiring Docker daemon and cascade-sandbox:latest",
        "ebpf_live: tests requiring Linux root, BTF, cgroup v2, and tracetree-loader",
        "harsh: harsh capture stress workload tests",
        "parity: strace vs --engine=ebpf quantitative parity tests",
    ]
    for marker in markers:
        config.addinivalue_line("markers", marker)


def build_trce_frame(raw_record: bytes) -> bytes:
    """Wrap a V1 binary event record in the M2 12-byte TRCE + len + CRC32 envelope."""
    crc = zlib.crc32(raw_record) & 0xFFFFFFFF
    return struct.pack("<III", TRCE_MAGIC, len(raw_record), crc) + raw_record


def find_loader_path() -> Optional[str]:
    """Locate compiled tracetree-loader binary if present on host."""
    candidates: List[str] = []
    env_loader = os.environ.get("TRACETREE_LOADER_PATH")
    if env_loader:
        candidates.append(env_loader)
    which_loader = shutil.which("tracetree-loader")
    if which_loader:
        candidates.append(which_loader)
    candidates.extend([
        str(Path.home() / "tt-main-build" / "tracetree-loader"),
        str(PROJECT_ROOT / "ebpf" / "tracetree-loader"),
        "/usr/local/bin/tracetree-loader",
    ])
    for cand in candidates:
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def has_docker_cascade_sandbox() -> Tuple[bool, str]:
    """Check whether Docker daemon is reachable and cascade-sandbox:latest exists."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return False, "docker CLI not found on PATH"
    try:
        ping = subprocess.run(
            [docker_bin, "info"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
        )
        if ping.returncode != 0:
            return False, f"docker daemon unreachable: {ping.stderr.strip()}"
        img = subprocess.run(
            [docker_bin, "image", "inspect", "cascade-sandbox:latest"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
        )
        if img.returncode != 0:
            return False, "Docker image 'cascade-sandbox:latest' not found"
        return True, "ok"
    except Exception as exc:
        return False, f"Docker check failed: {exc}"


def has_live_ebpf_env() -> Tuple[bool, str]:
    """Check whether the host satisfies live Linux/root/BTF/cgroup2/loader requirements."""
    if sys.platform != "linux":
        return False, f"Live eBPF requires Linux (running on {sys.platform})"
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        return False, f"Live eBPF requires root privileges (uid={os.geteuid()})"
    if not os.path.exists("/sys/kernel/btf/vmlinux"):
        return False, "Kernel BTF (/sys/kernel/btf/vmlinux) not found"
    if not os.path.exists("/sys/fs/cgroup/cgroup.controllers"):
        return False, "Unified cgroup v2 (/sys/fs/cgroup/cgroup.controllers) not available"
    loader = find_loader_path()
    if not loader:
        return False, "Executable tracetree-loader not found (set TRACETREE_LOADER_PATH)"
    return True, loader


def _find_bpftool_binary(bpftool_bin: Optional[str] = None) -> Optional[str]:
    """Locate bpftool via explicit override, PATH, or Linux sbin fallbacks."""
    if bpftool_bin:
        return bpftool_bin
    which_bin = shutil.which("bpftool")
    if which_bin:
        return which_bin
    for candidate in ("/usr/sbin/bpftool", "/sbin/bpftool"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def check_bpftool_zero_leaks(
    bpftool_bin: Optional[str] = None,
    docker_bin: Optional[str] = None,
    temp_root: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Inspect host bpftool prog/link state, leftover cascade-sandbox containers,
    and leftover tracetree_gate_* directories.
    """
    bpftool_exe = _find_bpftool_binary(bpftool_bin)
    docker_exe = docker_bin or shutil.which("docker")
    tmp_dir = temp_root or tempfile.gettempdir()

    result: Dict[str, Any] = {
        "bpftool_available": bool(bpftool_exe),
        "prog_tracepoint_count": 0,
        "link_tracepoint_count": 0,
        "tracetree_progs": [],
        "tracetree_links": [],
        "leftover_containers": [],
        "leftover_gate_dirs": sorted(glob.glob(os.path.join(tmp_dir, "tracetree_gate_*"))),
        "errors": [],
        "clean": True,
    }

    if not bpftool_exe and sys.platform.startswith("linux"):
        result["errors"].append(
            "bpftool binary not found on Linux (checked PATH, /usr/sbin/bpftool, /sbin/bpftool)"
        )

    if bpftool_exe:
        for kind, count_key, list_key in (
            ("prog", "prog_tracepoint_count", "tracetree_progs"),
            ("link", "link_tracepoint_count", "tracetree_links"),
        ):
            try:
                proc_j = subprocess.run(
                    [bpftool_exe, "-j", kind, "show"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if proc_j.returncode == 0 and proc_j.stdout.strip():
                    parsed = json.loads(proc_j.stdout)
                    if isinstance(parsed, list):
                        tp_entries = [
                            entry
                            for entry in parsed
                            if "tracepoint" in json.dumps(entry).lower()
                        ]
                        tt_entries = [
                            entry
                            for entry in tp_entries
                            if any(
                                tok in json.dumps(entry).lower()
                                for tok in (
                                    "tracetree",
                                    "tracepoint_sys_enter_",
                                    "raw_tracepoint_sched_process_",
                                )
                            )
                        ]
                        result[count_key] = len(tp_entries)
                        result[list_key] = tt_entries
                else:
                    proc_t = subprocess.run(
                        [bpftool_exe, kind, "show"],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    if proc_t.returncode == 0:
                        lines = [
                            ln for ln in proc_t.stdout.splitlines() if "tracepoint" in ln.lower()
                        ]
                        result[count_key] = len(lines)
                        result[list_key] = [
                            ln
                            for ln in lines
                            if any(
                                tok in ln.lower()
                                for tok in (
                                    "tracetree",
                                    "tracepoint_sys_enter_",
                                    "raw_tracepoint_sched_process_",
                                )
                            )
                        ]
                    else:
                        result["errors"].append(
                            f"bpftool {kind} show failed ({proc_t.returncode}): {proc_t.stderr.strip()}"
                        )
            except Exception as exc:
                result["errors"].append(f"bpftool {kind} check error: {exc}")

    if docker_exe:
        try:
            ps = subprocess.run(
                [
                    docker_exe,
                    "ps",
                    "-a",
                    "--filter",
                    "ancestor=cascade-sandbox:latest",
                    "--format",
                    "{{.ID}} {{.Names}} {{.Status}}",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if ps.returncode == 0:
                result["leftover_containers"] = [
                    ln.strip() for ln in ps.stdout.splitlines() if ln.strip()
                ]
        except Exception as exc:
            result["errors"].append(f"docker ps check error: {exc}")

    result["clean"] = (
        result["prog_tracepoint_count"] == 0
        and result["link_tracepoint_count"] == 0
        and not result["tracetree_progs"]
        and not result["tracetree_links"]
        and not result["leftover_containers"]
        and not result["leftover_gate_dirs"]
        and not result["errors"]
    )
    return result


def assert_zero_ebpf_leaks(
    bpftool_bin: Optional[str] = None,
    docker_bin: Optional[str] = None,
    temp_root: Optional[str] = None,
) -> Dict[str, Any]:
    """Assert zero leaked BPF tracepoint progs/links, containers, and gate dirs."""
    report = check_bpftool_zero_leaks(
        bpftool_bin=bpftool_bin,
        docker_bin=docker_bin,
        temp_root=temp_root,
    )
    assert report["prog_tracepoint_count"] == 0, (
        f"Leaked tracepoint BPF programs: {report}"
    )
    assert report["link_tracepoint_count"] == 0, (
        f"Leaked tracepoint BPF links: {report}"
    )
    assert not report["tracetree_progs"], f"Leaked TraceTree BPF progs: {report['tracetree_progs']}"
    assert not report["tracetree_links"], f"Leaked TraceTree BPF links: {report['tracetree_links']}"
    assert not report["leftover_containers"], (
        f"Leaked cascade-sandbox containers: {report['leftover_containers']}"
    )
    assert not report["leftover_gate_dirs"], (
        f"Leaked tracetree_gate_* dirs: {report['leftover_gate_dirs']}"
    )
    assert not report["errors"], f"Leak check errors: {report['errors']}"
    return report


# --------------------------------------------------------------------------- #
#  M2 Capability Detection Helpers (auto-activate M2 checks when M2 lands)
# --------------------------------------------------------------------------- #


def supports_trce_framing() -> bool:
    """Return True if monitor.ebpf_engine.decode_stream supports 12B TRCE+CRC32 framing."""
    from monitor.ebpf_engine import decode_stream
    from monitor.ebpf_schema import TRACETREE_EVENT_EXIT, encode_event

    raw = encode_event(
        TRACETREE_EVENT_EXIT,
        {"tgid": 123, "tid": 123, "ts_ns": 1000, "comm": "exit_probe"},
        {"exit_code": 0, "signal": 0, "is_group_exit": True},
    )
    framed = build_trce_frame(raw)
    stats: Dict[str, Any] = {}
    decoded = decode_stream([framed], stats=stats)
    return len(decoded) == 1 and stats.get("corrupt_records_count", 0) == 0


def supports_pre_exec_node_isolation() -> bool:
    """Return True if pre_exec sensitive opens are isolated from post-exec workload node."""
    from graph.builder import build_cascade_graph
    from monitor.ebpf_schema import (
        TRACETREE_EVENT_EXEC,
        TRACETREE_EVENT_OPENAT,
        encode_event,
        map_ebpf_to_parsed_data,
    )

    evts = [
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 500, "tid": 500, "ts_ns": 100, "start_time_ns": 10, "comm": "runc:[2:INIT]"},
            {"dfd": -100, "path": "/etc/shadow", "flags": 0, "mode": 0},
        ),
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 500, "tid": 500, "ts_ns": 200, "start_time_ns": 10, "comm": "sh"},
            {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        ),
    ]
    parsed = map_ebpf_to_parsed_data(evts)
    graph = build_cascade_graph(parsed)
    node_ids = {n["data"]["id"] for n in graph["nodes"]}
    if any("#pre_exec" in nid or "runtime_init" in nid for nid in node_ids):
        return True
    # Also detect if pre_exec sensitive open no longer scores severity on post-exec workload
    return graph["stats"].get("sensitive_file_count", 0) == 0


def supports_at_fdcwd_relative_handling() -> bool:
    """Return True if dfd==-100 relative openat paths are tagged relative rather than file_<digits>."""
    from monitor.ebpf_schema import (
        TRACETREE_EVENT_EXEC,
        TRACETREE_EVENT_OPENAT,
        encode_event,
        map_ebpf_to_parsed_data,
    )

    evts = [
        encode_event(
            TRACETREE_EVENT_EXEC,
            {"tgid": 501, "tid": 501, "ts_ns": 100, "start_time_ns": 10, "comm": "sh"},
            {"filename": "/bin/sh", "argv": "/bin/sh", "retval": 0},
        ),
        encode_event(
            TRACETREE_EVENT_OPENAT,
            {"tgid": 501, "tid": 501, "ts_ns": 200, "start_time_ns": 10, "comm": "sh"},
            {"dfd": -100, "path": "11", "flags": 0, "mode": 0},
        ),
    ]
    parsed = map_ebpf_to_parsed_data(evts)
    open_evt = [e for e in parsed["events"] if e["type"] == "openat"][0]
    details = open_evt.get("details", {})
    return bool(
        details.get("relative_cwd")
        or details.get("relative_unresolved")
        or open_evt.get("target", "").startswith("relative")
    )


# --------------------------------------------------------------------------- #
#  Pytest Fixtures
# --------------------------------------------------------------------------- #


@pytest.fixture
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Dict[str, Any]:
    """
    Isolate XDG_RUNTIME_DIR, cwd, and orchestrator.session._PROJECT_ROOT to tmp_path
    so tests never pollute ~/.local/share/tracetree/sessions, logs/, or .tracetree/.
    """
    xdg_dir = tmp_path / "xdg"
    xdg_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    work_dir = tmp_path / "work"
    work_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("XDG_RUNTIME_DIR", str(xdg_dir))
    monkeypatch.chdir(work_dir)

    try:
        import orchestrator.session as sess_mod

        monkeypatch.setattr(sess_mod, "_PROJECT_ROOT", work_dir)
    except Exception:
        pass

    env = os.environ.copy()
    env["XDG_RUNTIME_DIR"] = str(xdg_dir)
    env["PYTHONUNBUFFERED"] = "1"
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{PROJECT_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(PROJECT_ROOT)
    )

    return {
        "tmp_path": tmp_path,
        "xdg_dir": xdg_dir,
        "work_dir": work_dir,
        "env": env,
    }


@pytest.fixture
def shim_loader_path() -> str:
    """Path to the executable loader_shim.py subprocess."""
    assert LOADER_SHIM_PATH.is_file(), f"Missing {LOADER_SHIM_PATH}"
    if not os.access(LOADER_SHIM_PATH, os.X_OK):
        os.chmod(LOADER_SHIM_PATH, 0o755)
    return str(LOADER_SHIM_PATH)


@pytest.fixture
def live_ebpf_docker_env() -> Dict[str, Any]:
    """Gate live Docker + kernel eBPF tests; skips cleanly on macOS or non-root."""
    ebpf_ok, ebpf_info = has_live_ebpf_env()
    if not ebpf_ok:
        pytest.skip(f"Live eBPF prerequisite not met: {ebpf_info}")
    docker_ok, docker_info = has_docker_cascade_sandbox()
    if not docker_ok:
        pytest.skip(f"Live Docker prerequisite not met: {docker_info}")

    assert_zero_ebpf_leaks()
    try:
        yield {
            "loader_path": ebpf_info,
            "project_root": PROJECT_ROOT,
        }
    finally:
        assert_zero_ebpf_leaks()


def run_cli_subprocess(
    args: Iterable[str],
    env: Dict[str, str],
    cwd: Path,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    """Invoke cli.py in an isolated subprocess using the active Python interpreter."""
    cmd = [sys.executable, str(PROJECT_ROOT / "cli.py"), *args]
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
