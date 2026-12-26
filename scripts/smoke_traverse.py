#!/usr/bin/env python3
"""
TraceTree end-to-end smoke & user-surface traversal runner.

Designed for a 16 GB RAM MacBook Air with limited internal disk:
  - Writes ALL logs, reports, SARIF files, and CSV output to /Volumes/Lexar/tracetree_smoke
  - Runs strictly sequentially (1 container at a time) with a 2-second cooldown
  - Caps every direct container to 512m RAM, 0.25 CPU, 100 PIDs, and --network none
  - Uses only harmless, self-contained repository fixtures (test_targets/ and malicious_sim/)
    plus 3 tiny clean PyPI packages (six, idna, requests) via run_sandbox().
"""

import csv
import importlib
import json
import math
import os
import shutil
import subprocess
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

DEFAULT_OUT_DIR = Path("/Volumes/Lexar/tracetree_smoke")
DOCKER_BIN = "/Volumes/Lexar/AppPorts/Docker.app/Contents/Resources/bin/docker"
SANDBOX_IMAGE = "cascade-sandbox:latest"
COOLDOWN_SECONDS = 2.0

FEATURE_COLUMNS = [
    "node_count",
    "edge_count",
    "network_conn_count",
    "file_read_count",
    "execve_count",
    "total_severity",
    "suspicious_network_count",
    "sensitive_file_count",
    "max_severity",
    "temporal_pattern_count",
]


def _tail(text: str, limit: int = 800) -> str:
    if not text:
        return ""
    return text if len(text) <= limit else text[-limit:]


def _write_jsonl(path: Path, record: Dict[str, Any]) -> None:
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, default=str) + "\n")


class SmokeRecorder:
    def __init__(self, out_dir: Path) -> None:
        self.out_dir = out_dir
        self.logs_dir = out_dir / "logs"
        self.sarif_dir = out_dir / "sarif"
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.sarif_dir.mkdir(parents=True, exist_ok=True)
        self.jsonl_path = out_dir / "smoke_results.jsonl"
        self.csv_path = out_dir / "smoke_features.csv"
        self.report_path = out_dir / "SMOKE_REPORT.md"
        if self.jsonl_path.exists():
            self.jsonl_path.unlink()
        self.results: List[Dict[str, Any]] = []
        self.feature_rows: List[Dict[str, Any]] = []

    def add(
        self,
        stage: str,
        name: str,
        status: str,
        duration_s: float = 0.0,
        exit_code: Optional[int] = None,
        stdout: str = "",
        stderr: str = "",
        error: str = "",
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        rec = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "stage": stage,
            "name": name,
            "status": status,
            "duration_s": round(duration_s, 3),
            "exit_code": exit_code,
            "error": error,
            "stdout_tail": _tail(stdout),
            "stderr_tail": _tail(stderr),
            "details": details or {},
        }
        self.results.append(rec)
        _write_jsonl(self.jsonl_path, rec)
        print(f"[{status:4s}] {stage} :: {name} ({duration_s:.2f}s)" + (f" -> {error}" if error else ""), flush=True)

    def add_features(self, row: Dict[str, Any]) -> None:
        self.feature_rows.append(row)

    def flush_outputs(self) -> None:
        fieldnames = ["sample_name", "source", "expected_label", "verdict_state", "rf_is_malicious", "rf_risk_score", "event_count", "log_bytes"] + FEATURE_COLUMNS
        with open(self.csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            for row in self.feature_rows:
                writer.writerow(row)

        counts = {"PASS": 0, "WARN": 0, "FAIL": 0, "SKIP": 0}
        for r in self.results:
            counts[r["status"]] = counts.get(r["status"], 0) + 1

        lines = [
            "# TraceTree Smoke & Traversal Report",
            "",
            f"- Generated: `{datetime.now(timezone.utc).isoformat()}`",
            f"- Output dir: `{self.out_dir}`",
            f"- Counts: PASS={counts['PASS']} | WARN={counts['WARN']} | FAIL={counts['FAIL']} | SKIP={counts['SKIP']}",
            "",
            "## Step Results",
            "",
            "| Stage | Check | Status | Time (s) | Exit | Summary / Error |",
            "| :--- | :--- | :--- | ---: | ---: | :--- |",
        ]
        for r in self.results:
            summary = (r["error"] or r["details"].get("summary", "")).replace("|", "\\|").replace("\n", " ")[:140]
            exit_str = "" if r["exit_code"] is None else str(r["exit_code"])
            lines.append(f"| {r['stage']} | {r['name']} | {r['status']} | {r['duration_s']:.2f} | {exit_str} | {summary} |")

        if self.feature_rows:
            lines.extend([
                "",
                "## Extracted 10-Feature Pipeline Results",
                "",
                "| Sample | Expected | Verdict | Events | Log B | RF Risk | Sev | SensFile | SuspNet | Execve |",
                "| :--- | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
            ])
            for row in self.feature_rows:
                lines.append(
                    f"| {row['sample_name']} | {row['expected_label']} | {row['verdict_state']} "
                    f"| {row['event_count']} | {row['log_bytes']} | {row['rf_risk_score']} "
                    f"| {row['total_severity']} | {row['sensitive_file_count']} "
                    f"| {row['suspicious_network_count']} | {row['execve_count']} |"
                )

        self.report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_cmd(cmd: List[str], timeout: int = 120, env: Optional[Dict[str, str]] = None) -> subprocess.CompletedProcess:
    merged_env = os.environ.copy()
    docker_dir = str(Path(DOCKER_BIN).parent)
    if docker_dir not in merged_env.get("PATH", ""):
        merged_env["PATH"] = f"{docker_dir}:{merged_env.get('PATH', '')}"
    if env:
        merged_env.update(env)
    return subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        env=merged_env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def stage_preflight(rec: SmokeRecorder) -> None:
    t0 = time.monotonic()
    root_usage = shutil.disk_usage("/")
    lexar_usage = shutil.disk_usage(str(rec.out_dir))
    rec.add(
        "preflight",
        "disk_free",
        "PASS" if lexar_usage.free > 5 * 1024**3 else "FAIL",
        time.monotonic() - t0,
        details={
            "summary": f"root={root_usage.free / 1024**3:.1f} GiB free, lexar={lexar_usage.free / 1024**3:.1f} GiB free",
            "root_free_gib": round(root_usage.free / 1024**3, 2),
            "lexar_free_gib": round(lexar_usage.free / 1024**3, 2),
        },
    )

    t0 = time.monotonic()
    try:
        cp = run_cmd([DOCKER_BIN, "info", "--format", "{{json .}}"], timeout=20)
        if cp.returncode != 0:
            rec.add("preflight", "docker_info", "FAIL", time.monotonic() - t0, cp.returncode, cp.stdout, cp.stderr, "docker info failed")
        else:
            info = json.loads(cp.stdout)
            cpus = info.get("NCPU")
            mem_gib = round(info.get("MemTotal", 0) / 1024**3, 2)
            rec.add(
                "preflight",
                "docker_info",
                "PASS",
                time.monotonic() - t0,
                0,
                details={"summary": f"CPUs={cpus}, Mem={mem_gib} GiB, arch={info.get('Architecture')}, kernel={info.get('KernelVersion')}"},
            )
    except Exception as exc:
        rec.add("preflight", "docker_info", "FAIL", time.monotonic() - t0, error=str(exc))

    t0 = time.monotonic()
    try:
        cp = run_cmd([DOCKER_BIN, "image", "inspect", SANDBOX_IMAGE, "--format", "{{.Id}} {{.Architecture}}"], timeout=15)
        rec.add(
            "preflight",
            "sandbox_image",
            "PASS" if cp.returncode == 0 else "FAIL",
            time.monotonic() - t0,
            cp.returncode,
            cp.stdout,
            cp.stderr,
            "" if cp.returncode == 0 else f"{SANDBOX_IMAGE} missing",
            details={"summary": cp.stdout.strip()},
        )
    except Exception as exc:
        rec.add("preflight", "sandbox_image", "FAIL", time.monotonic() - t0, error=str(exc))

    modules = [
        "sandbox.sandbox",
        "monitor.parser",
        "monitor.verdict",
        "monitor.evidence",
        "monitor.signatures",
        "monitor.timeline",
        "monitor.yara",
        "monitor.sarif",
        "monitor.diff",
        "monitor.scanner",
        "graph.builder",
        "ml.detector",
        "ml.trainer",
        "mcp.client",
        "api.main",
        "watcher.session",
        "cli",
    ]
    for mod in modules:
        t0 = time.monotonic()
        try:
            importlib.import_module(mod)
            rec.add("imports", mod, "PASS", time.monotonic() - t0, details={"summary": "imported"})
        except Exception as exc:
            rec.add("imports", mod, "FAIL", time.monotonic() - t0, error=f"{type(exc).__name__}: {exc}", stderr=traceback.format_exc())

    t0 = time.monotonic()
    try:
        from ml.detector import get_ml_model
        model = get_ml_model()
        rec.add("preflight", "ml_model_load", "PASS", time.monotonic() - t0, details={"summary": f"loaded {type(model).__name__}"})
    except Exception as exc:
        rec.add("preflight", "ml_model_load", "FAIL", time.monotonic() - t0, error=f"{type(exc).__name__}: {exc}")


def stage_cli_surface(rec: SmokeRecorder) -> None:
    cli_bin = str(REPO_ROOT / "venv" / "bin" / "twig")
    dash_bin = str(REPO_ROOT / "venv" / "bin" / "twig")

    help_cmds = [
        ("root_help", [cli_bin, "--help"]),
        ("analyze_help", [cli_bin, "analyze", "--help"]),
        ("mcp_help", [cli_bin, "mcp", "--help"]),
        ("diff_help", [cli_bin, "diff", "--help"]),
        ("scan_help", [cli_bin, "scan", "--help"]),
        ("check_help", [cli_bin, "check", "--help"]),
        ("watch_help", [cli_bin, "watch", "--help"]),
        ("dashboard_help", [cli_bin, "dashboard", "--help"]),
        ("audit_help", [cli_bin, "audit", "--help"]),
    ]
    for name, cmd in help_cmds:
        t0 = time.monotonic()
        try:
            cp = run_cmd(cmd, timeout=30)
            rec.add(
                "cli_help",
                name,
                "PASS" if cp.returncode == 0 else "FAIL",
                time.monotonic() - t0,
                cp.returncode,
                cp.stdout,
                cp.stderr,
                "" if cp.returncode == 0 else f"exit {cp.returncode}",
                details={"summary": f"exit {cp.returncode}"},
            )
        except Exception as exc:
            rec.add("cli_help", name, "FAIL", time.monotonic() - t0, error=str(exc))

    cli_probes = [
        ("dashboard_check", [dash_bin, "dashboard", "--check"], {0, 1}, ""),
        ("scan_benign_pkg", [cli_bin, "scan", "test_targets/benign_pkg", "--no-exit-code"], {0}, ""),
        ("scan_malicious_pkg", [cli_bin, "scan", "test_targets/malicious_pkg", "--no-exit-code"], {0}, ""),
        ("scan_adv_mcp", [cli_bin, "scan", "test_targets/adversarial_mcp_server", "--no-exit-code"], {0}, ""),
        ("check_benign_pkg", [cli_bin, "check", "test_targets/benign_pkg/math_utils.py"], {1}, "does not execute directly"),
        ("check_malicious_pkg", [cli_bin, "check", "test_targets/malicious_pkg/setup.py"], {1}, "does not execute directly"),
        ("analyze_six_cli", [cli_bin, "analyze", "six", "--type", "pip"], {0, 2}, ""),
    ]
    for name, cmd, ok_codes, required_msg in cli_probes:
        t0 = time.monotonic()
        try:
            cp = run_cmd(cmd, timeout=150)
            (rec.logs_dir / f"cli_{name}.stdout.log").write_text(cp.stdout or "", encoding="utf-8")
            (rec.logs_dir / f"cli_{name}.stderr.log").write_text(cp.stderr or "", encoding="utf-8")
            combined = f"{cp.stdout or ''}\n{cp.stderr or ''}"
            msg_ok = (not required_msg) or (required_msg in combined)
            status = "PASS" if (cp.returncode in ok_codes and msg_ok) else "FAIL"
            err = ""
            if status != "PASS":
                err = f"unexpected exit {cp.returncode}" if cp.returncode not in ok_codes else f"missing expected text: {required_msg!r}"
            rec.add(
                "cli_probe",
                name,
                status,
                time.monotonic() - t0,
                cp.returncode,
                cp.stdout,
                cp.stderr,
                err,
                details={"summary": f"exit {cp.returncode}"},
            )
        except Exception as exc:
            rec.add("cli_probe", name, "FAIL", time.monotonic() - t0, error=f"{type(exc).__name__}: {exc}")
        time.sleep(COOLDOWN_SECONDS)


def _evaluate_strace_log(
    rec: SmokeRecorder,
    sample_name: str,
    source: str,
    expected_label: int,
    log_path: Path,
    duration_s: float,
    extra_details: Optional[Dict[str, Any]] = None,
) -> None:
    from graph.builder import build_cascade_graph
    from ml.detector import detect_anomaly, map_features
    from monitor.parser import parse_strace_log
    from monitor.sarif import generate_sarif_report
    from monitor.signatures import load_signatures, match_signatures
    from monitor.timeline import detect_temporal_patterns
    from monitor.verdict import decide

    if not log_path.exists() or log_path.stat().st_size == 0:
        rec.add(source, sample_name, "FAIL", duration_s, error=f"empty or missing strace log: {log_path}")
        return

    log_bytes = log_path.stat().st_size
    parsed = parse_strace_log(str(log_path))
    events = parsed.get("events", [])
    temporal = detect_temporal_patterns(parsed)
    parsed.setdefault("stats", {})["temporal_pattern_count"] = len(temporal)
    sigs = match_signatures(parsed, load_signatures())
    parsed.setdefault("stats", {})["signature_count"] = len(sigs)
    graph_data = build_cascade_graph(parsed, sigs)
    features = map_features(graph_data, parsed)
    finite_ok = len(features) == len(FEATURE_COLUMNS) and all(math.isfinite(float(v)) for v in features)

    rf_verdict = detect_anomaly(graph_data, parsed)
    three_state = decide(
        parsed_data=parsed,
        graph_stats=graph_data.get("stats", {}),
        rf_probability=getattr(rf_verdict, "ml_probability", None),
    )

    sarif_path = rec.sarif_dir / f"{sample_name}.sarif.json"
    generate_sarif_report(
        target=sample_name,
        parsed_data=parsed,
        graph_data=graph_data,
        signature_matches=sigs,
        temporal_patterns=temporal,
        is_malicious=(three_state.state == "MALICIOUS"),
        confidence=float(getattr(rf_verdict, "risk_score", 0.0)),
        output_path=str(sarif_path),
    )

    row: Dict[str, Any] = {
        "sample_name": sample_name,
        "source": source,
        "expected_label": expected_label,
        "verdict_state": three_state.state,
        "rf_is_malicious": bool(getattr(rf_verdict, "is_malicious", False)),
        "rf_risk_score": round(float(getattr(rf_verdict, "risk_score", 0.0)), 2),
        "event_count": len(events),
        "log_bytes": log_bytes,
    }
    for col, val in zip(FEATURE_COLUMNS, features):
        row[col] = val
    rec.add_features(row)

    evidence_rules = [e.rule for e in getattr(three_state, "evidence", [])]
    status = "PASS"
    note = f"state={three_state.state}, events={len(events)}, log={log_bytes}B, rf={row['rf_risk_score']}, rules={evidence_rules}"
    if not finite_ok:
        status = "FAIL"
        note = f"invalid feature vector: {features}"
    elif len(events) == 0:
        status = "WARN"
        note = f"0 parsed events from {log_bytes}B log"
    elif expected_label == 1 and three_state.state == "CLEAN":
        status = "WARN"
        note = f"MISSED_MALICIOUS (state=CLEAN) events={len(events)} rules={evidence_rules}"
    elif expected_label == 0 and three_state.state == "MALICIOUS":
        status = "WARN"
        note = f"FALSE_POSITIVE (state=MALICIOUS) rules={evidence_rules}"

    details = {"summary": note, "evidence_rules": evidence_rules, "sig_count": len(sigs), "temporal_count": len(temporal), "sarif": str(sarif_path)}
    if extra_details:
        details.update(extra_details)
    rec.add(source, sample_name, status, duration_s, details=details)


def _run_isolated_container_strace(
    mount_dir: Path,
    container_cmd: str,
    log_out: Path,
    timeout: int = 45,
) -> subprocess.CompletedProcess:
    inner = (
        "mkdir -p ~/.aws && "
        "printf '[default]\\naws_access_key_id = AKIAHONEYPOT\\naws_secret_access_key = honeypot\\n' > ~/.aws/credentials && "
        "printf 'fake_db_password=honeypot\\n' > ~/.env && "
        f"strace -f -t -e trace=all -yy -s 1000 -o /tmp/strace.log bash -c {json.dumps(container_cmd)} > /tmp/target.out 2>&1; "
        "rc=$?; "
        "cp /tmp/strace.log /out/strace.log 2>/dev/null || true; "
        "cp /tmp/target.out /out/target.out 2>/dev/null || true; "
        "exit $rc"
    )
    out_mount = log_out.parent
    out_mount.mkdir(parents=True, exist_ok=True)
    for stale in (log_out, out_mount / "target.out"):
        if stale.exists():
            stale.unlink()
    cname = f"tt-smoke-{int(time.time() * 1000)}"
    cmd = [
        DOCKER_BIN,
        "run",
        "--name",
        cname,
        "--rm",
        "--network",
        "none",
        "--memory",
        "512m",
        "--cpus",
        "0.25",
        "--pids-limit",
        "100",
        "-v",
        f"{mount_dir}:/work:ro",
        "-v",
        f"{out_mount}:/out:rw",
        SANDBOX_IMAGE,
        "/bin/bash",
        "-c",
        inner,
    ]
    try:
        return run_cmd(cmd, timeout=timeout)
    finally:
        run_cmd([DOCKER_BIN, "rm", "-f", cname], timeout=10)


def stage_sandbox_pipeline(rec: SmokeRecorder) -> None:
    from sandbox.sandbox import run_sandbox

    # Ensure docker is on PATH for docker-py / subprocesses
    docker_dir = str(Path(DOCKER_BIN).parent)
    if docker_dir not in os.environ.get("PATH", ""):
        os.environ["PATH"] = f"{docker_dir}:{os.environ.get('PATH', '')}"

    # 3A: Clean PyPI packages through TraceTree's real run_sandbox()
    for pkg in ("six", "idna", "requests"):
        t0 = time.monotonic()
        try:
            log_path_str = run_sandbox(pkg, target_type="pip", engine="strace")
            dur = time.monotonic() - t0
            if not log_path_str:
                rec.add("sandbox_clean_pip", pkg, "FAIL", dur, error="run_sandbox returned empty log path")
            else:
                src = Path(log_path_str)
                dst = rec.logs_dir / f"pip_{pkg}_strace.log"
                if src.exists():
                    shutil.copy2(src, dst)
                _evaluate_strace_log(rec, f"pip_{pkg}", "sandbox_clean_pip", 0, dst, dur, {"orig_log": str(src)})
        except Exception as exc:
            rec.add("sandbox_clean_pip", pkg, "FAIL", time.monotonic() - t0, error=f"{type(exc).__name__}: {exc}")
        time.sleep(COOLDOWN_SECONDS)

    # 3B: Benign workload under --network none
    workloads_dir = REPO_ROOT / "tests" / "e2e" / "workloads"
    if (workloads_dir / "benign_basic.sh").exists():
        run_dir = rec.logs_dir / "run_benign_basic"
        log_file = run_dir / "strace.log"
        t0 = time.monotonic()
        try:
            cp = _run_isolated_container_strace(workloads_dir, "bash /work/benign_basic.sh", log_file, timeout=45)
            _evaluate_strace_log(rec, "benign_basic", "sandbox_benign_sim", 0, log_file, time.monotonic() - t0, {"container_rc": cp.returncode})
        except Exception as exc:
            rec.add("sandbox_benign_sim", "benign_basic", "FAIL", time.monotonic() - t0, error=str(exc))
        time.sleep(COOLDOWN_SECONDS)

    # 3C: All 10 harmless simulated malicious scripts (m01..m10) under --network none
    mal_sim_dir = REPO_ROOT / "tests" / "e2e" / "malicious_sim"
    for script in sorted(mal_sim_dir.glob("m*.sh")):
        run_dir = rec.logs_dir / f"run_{script.stem}"
        log_file = run_dir / "strace.log"
        t0 = time.monotonic()
        try:
            cp = _run_isolated_container_strace(mal_sim_dir, f"bash /work/{script.name}", log_file, timeout=45)
            _evaluate_strace_log(rec, script.stem, "sandbox_malicious_sim", 1, log_file, time.monotonic() - t0, {"container_rc": cp.returncode})
        except Exception as exc:
            rec.add("sandbox_malicious_sim", script.stem, "FAIL", time.monotonic() - t0, error=str(exc))
        time.sleep(COOLDOWN_SECONDS)

    # 3D: Local test_targets/malicious_pkg/setup.py under --network none (honeypots only, no egress)
    mal_pkg_dir = REPO_ROOT / "test_targets" / "malicious_pkg"
    if (mal_pkg_dir / "setup.py").exists():
        run_dir = rec.logs_dir / "run_malicious_pkg_setup"
        log_file = run_dir / "strace.log"
        t0 = time.monotonic()
        try:
            cp = _run_isolated_container_strace(
                mal_pkg_dir,
                "cp -r /work /tmp/mpkg && cd /tmp/mpkg && python3 setup.py install",
                log_file,
                timeout=45,
            )
            _evaluate_strace_log(rec, "malicious_pkg_setup", "sandbox_malicious_sim", 1, log_file, time.monotonic() - t0, {"container_rc": cp.returncode})
        except Exception as exc:
            rec.add("sandbox_malicious_sim", "malicious_pkg_setup", "FAIL", time.monotonic() - t0, error=str(exc))
        time.sleep(COOLDOWN_SECONDS)


def stage_yara_and_unit_tests(rec: SmokeRecorder) -> None:
    from monitor.yara import scan_with_yara

    t0 = time.monotonic()
    try:
        matches = scan_with_yara(package_dir=str(REPO_ROOT / "test_targets" / "malicious_pkg"))
        rec.add("static_yara", "test_targets/malicious_pkg", "PASS", time.monotonic() - t0, details={"summary": f"yara_matches={len(matches)}"})
    except Exception as exc:
        rec.add("static_yara", "test_targets/malicious_pkg", "FAIL", time.monotonic() - t0, error=f"{type(exc).__name__}: {exc}")

    pytest_bin = str(REPO_ROOT / "venv" / "bin" / "pytest")
    if Path(pytest_bin).exists():
        t0 = time.monotonic()
        try:
            cp = run_cmd([pytest_bin, "tests/unit", "-q", "--maxfail=20"], timeout=180)
            (rec.logs_dir / "pytest_unit.log").write_text((cp.stdout or "") + "\n" + (cp.stderr or ""), encoding="utf-8")
            rec.add(
                "unit_tests",
                "pytest tests/unit",
                "PASS" if cp.returncode == 0 else "WARN",
                time.monotonic() - t0,
                cp.returncode,
                cp.stdout,
                cp.stderr,
                "" if cp.returncode == 0 else f"pytest exit {cp.returncode}",
                details={"summary": _tail(cp.stdout.strip().splitlines()[-1] if cp.stdout.strip() else "", 120)},
            )
        except Exception as exc:
            rec.add("unit_tests", "pytest tests/unit", "FAIL", time.monotonic() - t0, error=str(exc))


def stage_replay_saved_logs(rec: SmokeRecorder) -> None:
    """Re-evaluate already-captured strace logs on Lexar without re-running Docker."""
    for pkg in ("six", "idna", "requests"):
        log_file = rec.logs_dir / f"pip_{pkg}_strace.log"
        _evaluate_strace_log(rec, f"pip_{pkg}", "sandbox_clean_pip", 0, log_file, 0.0)

    _evaluate_strace_log(rec, "benign_basic", "sandbox_benign_sim", 0, rec.logs_dir / "run_benign_basic" / "strace.log", 0.0)
    mal_sim_dir = REPO_ROOT / "tests" / "e2e" / "malicious_sim"
    for script in sorted(mal_sim_dir.glob("m*.sh")):
        _evaluate_strace_log(rec, script.stem, "sandbox_malicious_sim", 1, rec.logs_dir / f"run_{script.stem}" / "strace.log", 0.0)
    _evaluate_strace_log(rec, "malicious_pkg_setup", "sandbox_malicious_sim", 1, rec.logs_dir / "run_malicious_pkg_setup" / "strace.log", 0.0)


def main() -> int:
    out_dir = Path(os.environ.get("TRACETREE_SMOKE_OUT", str(DEFAULT_OUT_DIR)))
    if str(out_dir).startswith("/Volumes/") and not Path("/Volumes/Lexar").exists():
        print("ERROR: /Volumes/Lexar is not mounted; refusing to write smoke output to internal SSD.", file=sys.stderr)
        return 2

    rec = SmokeRecorder(out_dir)
    print(f"TraceTree Smoke Traversal -> {out_dir}")
    print("=" * 64)
    try:
        if "--replay-only" in sys.argv:
            stage_replay_saved_logs(rec)
        else:
            stage_preflight(rec)
            stage_cli_surface(rec)
            stage_sandbox_pipeline(rec)
            stage_yara_and_unit_tests(rec)
    finally:
        rec.flush_outputs()
    print("=" * 64)
    print(f"Report:   {rec.report_path}")
    print(f"JSONL:    {rec.jsonl_path}")
    print(f"Features: {rec.csv_path}")
    failed = sum(1 for r in rec.results if r.get("status") == "FAIL")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
