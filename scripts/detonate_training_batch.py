#!/usr/bin/env python3
"""
Step 2: Sequentially detonate Step 1 archives inside isolated --network none
Docker containers and extract TraceTree's 10-feature numeric CSV directly to
/Volumes/Lexar/tracetree_training/real_features.csv for Google Colab training.

Safety guarantees:
  - Encrypted malicious ZIPs are NEVER extracted on the macOS host; they are
    decrypted only inside an ephemeral --network none container into /tmp.
  - Strict zip-slip containment and 32 MiB extracted size cap inside container.
  - Container caps: --network none, --memory 512m, --cpus 0.25, --pids-limit 100,
    --security-opt no-new-privileges (+ sandbox/deny.json seccomp when present).
  - Strictly sequential (1 container at a time) + cooldown to keep a 16 GB Mac cool.
  - Symmetric install command + honeypots for both clean and malicious samples
    to avoid label leakage from different harness behavior.
"""

import argparse
import csv
import json
import math
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

DEFAULT_DATA_ROOT = Path("/Volumes/Lexar/tracetree_training")
DOCKER_BIN = "/Volumes/Lexar/AppPorts/Docker.app/Contents/Resources/bin/docker"
SANDBOX_IMAGE = "cascade-sandbox:latest"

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

CSV_COLUMNS = [
    "sample_key",
    "package_name",
    "family",
    "sha256",
    "is_malicious",
    "source",
    "install_format",
    "container_rc",
    "log_bytes",
    "event_count",
    "verdict_state",
    "evidence_rules",
    "import_ran",
    "import_rc",
    "import_events",
    "import_verdict",
    "import_rules",
    "sinkhole_dns_queries",
    "sinkhole_unique_domains",
    "sinkhole_http_hits",
    "sinkhole_tls_hits",
    "sinkhole_bytes_received",
    "sinkhole_domains",
    "probe_mode",
] + FEATURE_COLUMNS

# Executed strictly INSIDE the --network none Docker container.
# Keeps decryption, zip-slip checks, size limits, and pip install off the host.
_CONTAINER_RUNNER_PY = r"""
import os, pathlib, shutil, subprocess, sys, tarfile, tempfile, zipfile

in_file = pathlib.Path("/in") / os.environ["TT_FILENAME"]
is_encrypted = os.environ.get("TT_ENCRYPTED", "0") == "1"
max_extract_bytes = 32 * 1024 * 1024
work = pathlib.Path("/tmp/tt_work")
pkg_dir = pathlib.Path("/tmp/tt_pkg")
work.mkdir(parents=True, exist_ok=True)
pkg_dir.mkdir(parents=True, exist_ok=True)

# Harmless honeypot files inside container only (symmetric across clean & malicious)
home = pathlib.Path.home()
aws_dir = home / ".aws"
aws_dir.mkdir(parents=True, exist_ok=True)
(aws_dir / "credentials").write_text(
    "[default]\naws_access_key_id = AKIAHONEYPOTEXAMPLE\naws_secret_access_key = honeypot_secret\n",
    encoding="utf-8",
)
(home / ".env").write_text("fake_db_password=honeypot_db_pass\n", encoding="utf-8")

def safe_extract_zip(zp: pathlib.Path, dst: pathlib.Path, pwd=None) -> None:
    dst_res = dst.resolve()
    total = 0
    with zipfile.ZipFile(zp) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            total += info.file_size
            if total > max_extract_bytes:
                raise RuntimeError("zip exceeds 32 MiB cap")
            target = (dst / info.filename).resolve()
            if dst_res not in target.parents:
                raise RuntimeError(f"blocked zip-slip path: {info.filename}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r", pwd=pwd) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)

def find_install_target(root: pathlib.Path):
    # Direct wheel/sdist first
    for ext in ("*.whl", "*.tar.gz", "*.tgz"):
        hits = sorted(root.rglob(ext))
        if hits:
            return str(hits[0]), ("wheel" if ext == "*.whl" else "sdist_nested")
    # Extracted source tree with setup.py or pyproject.toml
    for marker in ("setup.py", "pyproject.toml"):
        hits = sorted(root.rglob(marker))
        if hits:
            return str(hits[0].parent), f"source_{marker}"
    return None, "no_install_marker"

def safe_extract_tar(tp: pathlib.Path, dst: pathlib.Path) -> None:
    # Zip-slip-safe, size-capped tar extraction. Skips symlinks/hardlinks/devices
    # (path-escape vectors) and regular-only files, mirroring safe_extract_zip.
    dst_res = dst.resolve()
    total = 0
    with tarfile.open(tp, "r:*") as tf:
        for member in tf.getmembers():
            target = (dst / member.name).resolve()
            if target != dst_res and dst_res not in target.parents:
                raise RuntimeError(f"blocked tar-slip path: {member.name}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isreg():
                continue
            total += max(0, member.size)
            if total > max_extract_bytes:
                raise RuntimeError("tar exceeds 32 MiB cap")
            target.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(member)
            if src is None:
                continue
            with src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)

def _locate_import_root(exdir: pathlib.Path) -> str:
    # sdists extract to <name>-<ver>/...; the import root is the dir holding
    # setup.py/pyproject.toml, else the single top-level dir, else exdir itself.
    for marker in ("setup.py", "pyproject.toml"):
        hits = sorted(exdir.rglob(marker))
        if hits:
            return str(hits[0].parent)
    subdirs = [p for p in exdir.iterdir() if p.is_dir()]
    return str(subdirs[0]) if len(subdirs) == 1 else str(exdir)

install_target = None
install_format = "unknown"

if is_encrypted:
    safe_extract_zip(in_file, work, pwd=b"infected")
    install_target, install_format = find_install_target(work)
elif in_file.name.endswith(".whl"):
    dst_whl = pkg_dir / in_file.name
    shutil.copy2(in_file, dst_whl)
    install_target = str(dst_whl)
    install_format = "wheel"
elif in_file.name.endswith((".tar.gz", ".tgz")):
    dst_tgz = pkg_dir / in_file.name
    shutil.copy2(in_file, dst_tgz)
    install_target = str(dst_tgz)
    install_format = "sdist"
else:
    install_format = "unsupported"

print(f"TT_FORMAT={install_format}", flush=True)
if not install_target:
    sys.exit(42)

# Optional zero-egress in-container sinkhole (started BEFORE strace attaches)
sinkhole_proc = None
if os.environ.get("TT_SINKHOLE", "0") == "1" and pathlib.Path("/sinkhole.py").exists():
    import time as _time
    ready_file = pathlib.Path("/tmp/tt_sinkhole_ready")
    ready_file.unlink(missing_ok=True)
    pathlib.Path("/etc/resolv.conf").write_text("nameserver 127.0.0.1\noptions timeout:1 attempts:1\n", encoding="utf-8")
    sh_env = os.environ.copy()
    sh_env["TT_SINKHOLE_LOG"] = "/out/sinkhole_events.jsonl"
    sh_env["TT_SINKHOLE_READY"] = str(ready_file)
    sinkhole_proc = subprocess.Popen(["python3", "/sinkhole.py"], env=sh_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(40):
        if ready_file.exists():
            break
        _time.sleep(0.05)

try:
    cmd = [
        "strace", "-f", "-t", "-e", "trace=all", "-yy", "-s", "1000",
        "-o", "/out/strace.log",
        "pip", "install", "--no-index", "--no-deps", "--no-build-isolation",
        "--break-system-packages",
        install_target,
    ]
    # Fallback without --break-system-packages if older pip
    cp = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=35)
    if "no such option: --break-system-packages" in (cp.stderr or "").lower():
        cmd.remove("--break-system-packages")
        cp = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=35)

    # Optional symmetric import-time probe (catches payloads hidden in __init__.py).
    # NOTE: runs regardless of pip's return code. Malicious setup.py often exits
    # non-zero, and import-time payloads live in __init__.py, so gating on a clean
    # install silently skipped most malware. We import from the extracted source
    # tree directly (PYTHONPATH) so the payload fires even when pip install failed.
    if os.environ.get("TT_WITH_IMPORT", "0") == "1":
        raw_name = os.environ.get("TT_PKG_NAME", "").strip()
        candidates = []
        if raw_name:
            candidates.append(raw_name.replace("-", "_"))
            candidates.append(raw_name.replace("-", "_").lower())
        import importlib.metadata as md
        for dist in md.distributions():
            dname = (dist.metadata.get("Name") or "").lower().replace("_", "-")
            if raw_name and dname == raw_name.lower().replace("_", "-"):
                tl = dist.read_text("top_level.txt")
                if tl:
                    for line in tl.splitlines():
                        mod = line.strip()
                        if mod and mod not in candidates:
                            candidates.insert(0, mod)
                break
        # Fallback: discover top-level modules in the extracted source tree so
        # import-time payloads detonate even when pip could not register metadata.
        # For archive inputs the install_target is the archive FILE itself; its
        # parent dir holds no importable source. Extract it and locate the real
        # import root so PYTHONPATH points at a tree the probe can import from.
        src_dir = ""
        try:
            it = pathlib.Path(install_target)
            if it.is_dir():
                src_dir = str(it)
            elif it.name.endswith((".tar.gz", ".tgz")):
                exdir = pathlib.Path(tempfile.mkdtemp(prefix="tt_src_"))
                safe_extract_tar(it, exdir)
                src_dir = _locate_import_root(exdir)
            elif it.name.endswith(".whl"):
                exdir = pathlib.Path(tempfile.mkdtemp(prefix="tt_src_"))
                safe_extract_zip(it, exdir)
                src_dir = _locate_import_root(exdir)
            else:
                src_dir = str(it.parent)
        except Exception:
            src_dir = ""
        if src_dir:
            sp = pathlib.Path(src_dir)
            for initpy in sp.glob("*/__init__.py"):
                m = initpy.parent.name
                if m and m not in candidates:
                    candidates.append(m)
            for modpy in sp.glob("*.py"):
                m = modpy.stem
                if m not in ("setup",) and m not in candidates:
                    candidates.append(m)
        candidates = [c for c in dict.fromkeys(candidates) if c]
        print(f"TT_IMPORT_NAMES={','.join(candidates)}", flush=True)
        if candidates:
            imp_env = os.environ.copy()
            imp_env["TT_IMPORT_NAMES"] = ",".join(candidates)
            if src_dir:
                imp_env["PYTHONPATH"] = src_dir + os.pathsep + imp_env.get("PYTHONPATH", "")
            imp_snippet = (
                "import importlib, os\n"
                "for n in os.environ.get('TT_IMPORT_NAMES','').split(','):\n"
                "    n = n.strip()\n"
                "    if not n:\n        continue\n"
                "    try:\n        importlib.import_module(n)\n"
                "    except Exception as e:\n        print('imp_fail', n, type(e).__name__)\n"
            )
            imp_cmd = [
                "strace", "-f", "-t", "-e", "trace=all", "-yy", "-s", "1000",
                "-o", "/out/strace_import.log",
                "python3", "-c", imp_snippet,
            ]
            try:
                imp_cp = subprocess.run(imp_cmd, env=imp_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=8)
                print(f"TT_IMPORT_RC={imp_cp.returncode}", flush=True)
            except subprocess.TimeoutExpired:
                print("TT_IMPORT_RC=124", flush=True)
finally:
    if sinkhole_proc is not None:
        sinkhole_proc.terminate()
        try:
            sinkhole_proc.wait(timeout=2)
        except Exception:
            sinkhole_proc.kill()
sys.exit(cp.returncode)
"""


def _load_manifest(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    if not path.exists():
        return rows
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def _probe_mode_string(with_import: bool, sinkhole: bool) -> str:
    parts = []
    if with_import:
        parts.append("import")
    if sinkhole:
        parts.append("sinkhole")
    return "+".join(parts) if parts else "install"


def _row_covers_probes(row: Dict[str, str], with_import: bool, sinkhole: bool) -> bool:
    mode = (row.get("probe_mode") or "").strip()
    tokens = {t for t in mode.split("+") if t}
    if with_import and "import" not in tokens and row.get("import_ran") != "1":
        return False
    if sinkhole and "sinkhole" not in tokens:
        return False
    return True


def _load_done_shas(
    csv_path: Path,
    with_import: bool = False,
    sinkhole: bool = False,
) -> Set[str]:
    """Return SHAs that already have a usable capture covering the requested probes."""
    done: Set[str] = set()
    if not csv_path.exists():
        return done
    with open(csv_path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            sha = (row.get("sha256") or "").strip()
            if not sha:
                continue
            try:
                rc = int(row.get("container_rc") or -1)
            except ValueError:
                rc = -1
            try:
                log_bytes = int(row.get("log_bytes") or 0)
            except ValueError:
                log_bytes = 0
            # Do not treat missing input (-1), timeout (124), docker error (125), or NO_LOG rows as done
            if rc in (-1, 124, 125) or log_bytes <= 0:
                continue
            if not _row_covers_probes(row, with_import=with_import, sinkhole=sinkhole):
                continue
            done.add(sha)
    return done


def _is_under_mounted_lexar(path: Path) -> bool:
    lexar = Path("/Volumes/Lexar")
    if not lexar.exists() or not lexar.is_mount():
        return False
    try:
        path.resolve().relative_to(lexar.resolve())
        return True
    except ValueError:
        return False


def _append_csv_row(csv_path: Path, row: Dict[str, Any]) -> None:
    exists = csv_path.exists() and csv_path.stat().st_size > 0
    with open(csv_path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS, extrasaction="ignore")
        if not exists:
            writer.writeheader()
        writer.writerow(row)


def _run_container(
    sample: Dict[str, Any],
    out_dir: Path,
    timeout_s: int,
    seccomp_arg: Optional[str],
    with_import: bool = False,
    sinkhole: bool = False,
) -> Dict[str, Any]:
    local_file = Path(sample["local_file"])
    if not local_file.exists():
        return {"rc": -1, "format": "missing_file", "error": f"missing {local_file}"}

    out_dir.mkdir(parents=True, exist_ok=True)
    for fname in ("strace.log", "strace_import.log", "sinkhole_events.jsonl"):
        lp = out_dir / fname
        if lp.exists():
            lp.unlink()

    cname = f"tt-det-{os.getpid()}-{int(time.time() * 1000)}"
    cmd = [
        DOCKER_BIN, "run",
        "--name", cname,
        "--rm",
        "--network", "none",
        "--memory", "512m",
        "--cpus", "0.25",
        "--pids-limit", "100",
        "--security-opt", "no-new-privileges",
    ]
    if seccomp_arg:
        cmd.extend(["--security-opt", seccomp_arg])
    if sinkhole:
        sinkhole_script = REPO_ROOT / "sandbox" / "sinkhole.py"
        cmd.extend(["-v", f"{sinkhole_script}:/sinkhole.py:ro"])
    cmd.extend([
        "-e", f"TT_FILENAME={local_file.name}",
        "-e", f"TT_ENCRYPTED={'1' if sample.get('encrypted') else '0'}",
        "-e", f"TT_WITH_IMPORT={'1' if with_import else '0'}",
        "-e", f"TT_SINKHOLE={'1' if sinkhole else '0'}",
        "-e", f"TT_PKG_NAME={sample.get('package_name', '')}",
        "-v", f"{local_file.parent}:/in:ro",
        "-v", f"{out_dir}:/out:rw",
        SANDBOX_IMAGE,
        "python3", "-c", _CONTAINER_RUNNER_PY,
    ])
    try:
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
        fmt = "unknown"
        imp_rc = ""
        for line in (cp.stdout or "").splitlines():
            if line.startswith("TT_FORMAT="):
                fmt = line.split("=", 1)[1].strip()
            elif line.startswith("TT_IMPORT_RC="):
                imp_rc = line.split("=", 1)[1].strip()
        return {"rc": cp.returncode, "format": fmt, "import_rc": imp_rc, "stderr": (cp.stderr or "")[-300:]}
    except subprocess.TimeoutExpired:
        return {"rc": 124, "format": "timeout", "import_rc": "", "stderr": f"timeout after {timeout_s}s"}
    finally:
        subprocess.run([DOCKER_BIN, "rm", "-f", cname], capture_output=True, timeout=10)


def _extract_row(sample: Dict[str, Any], log_path: Path, run_res: Dict[str, Any]) -> Dict[str, Any]:
    from graph.builder import build_cascade_graph
    from ml.detector import map_features
    from monitor.parser import parse_strace_log
    from monitor.timeline import detect_temporal_patterns
    from monitor.verdict import decide

    row: Dict[str, Any] = {
        "sample_key": sample.get("key", ""),
        "package_name": sample.get("package_name", ""),
        "family": sample.get("family", sample.get("package_name", "")),
        "sha256": sample.get("sha256", ""),
        "is_malicious": int(sample.get("label", 0)),
        "source": sample.get("source", ""),
        "install_format": run_res.get("format", "unknown"),
        "container_rc": run_res.get("rc", -1),
        "log_bytes": log_path.stat().st_size if log_path.exists() else 0,
        "event_count": 0,
        "verdict_state": "NO_LOG",
        "evidence_rules": "",
        "import_ran": 0,
        "import_rc": run_res.get("import_rc", ""),
        "import_events": 0,
        "import_verdict": "",
        "import_rules": "",
        "sinkhole_dns_queries": 0,
        "sinkhole_unique_domains": 0,
        "sinkhole_http_hits": 0,
        "sinkhole_tls_hits": 0,
        "sinkhole_bytes_received": 0,
        "sinkhole_domains": "",
    }
    for col in FEATURE_COLUMNS:
        row[col] = 0

    sh_log = log_path.parent / "sinkhole_events.jsonl"
    if sh_log.exists() and sh_log.stat().st_size > 0:
        dns_q = 0
        http_h = 0
        tls_h = 0
        bytes_rx = 0
        domains: Set[str] = set()
        for line in sh_log.read_text(encoding="utf-8", errors="ignore").splitlines():
            try:
                evt = json.loads(line)
            except json.JSONDecodeError:
                continue
            proto = evt.get("proto")
            if proto == "dns":
                dns_q += 1
                if evt.get("domain"):
                    domains.add(str(evt["domain"]).lower())
            elif proto == "http":
                http_h += 1
                bytes_rx += int(evt.get("bytes_received", 0) or 0)
                if evt.get("host"):
                    domains.add(str(evt["host"]).lower())
            elif proto == "tls":
                tls_h += 1
                bytes_rx += int(evt.get("bytes_received", 0) or 0)
                if evt.get("sni"):
                    domains.add(str(evt["sni"]).lower())
        row["sinkhole_dns_queries"] = dns_q
        row["sinkhole_unique_domains"] = len(domains)
        row["sinkhole_http_hits"] = http_h
        row["sinkhole_tls_hits"] = tls_h
        row["sinkhole_bytes_received"] = bytes_rx
        row["sinkhole_domains"] = ",".join(sorted(domains)[:10])

    if not log_path.exists() or log_path.stat().st_size == 0:
        return row

    parsed = parse_strace_log(str(log_path))
    temporal = detect_temporal_patterns(parsed)
    parsed.setdefault("stats", {})["temporal_pattern_count"] = len(temporal)
    graph_data = build_cascade_graph(parsed)
    features = map_features(graph_data, parsed)
    verdict = decide(parsed_data=parsed, graph_stats=graph_data.get("stats", {}))

    row["event_count"] = len(parsed.get("events", []))
    row["verdict_state"] = verdict.state
    row["evidence_rules"] = ",".join(sorted({e.rule for e in verdict.evidence}))
    for col, val in zip(FEATURE_COLUMNS, features):
        num = float(val)
        row[col] = num if math.isfinite(num) else 0.0

    # Parse optional import-time trace without mutating install-time feature columns
    imp_log = log_path.parent / "strace_import.log"
    if imp_log.exists() and imp_log.stat().st_size > 0:
        imp_parsed = parse_strace_log(str(imp_log))
        imp_temp = detect_temporal_patterns(imp_parsed)
        imp_parsed.setdefault("stats", {})["temporal_pattern_count"] = len(imp_temp)
        imp_graph = build_cascade_graph(imp_parsed)
        imp_verdict = decide(parsed_data=imp_parsed, graph_stats=imp_graph.get("stats", {}))
        row["import_ran"] = 1
        row["import_events"] = len(imp_parsed.get("events", []))
        row["import_verdict"] = imp_verdict.state
        row["import_rules"] = ",".join(sorted({e.rule for e in imp_verdict.evidence}))
    return row


def main() -> int:
    parser = argparse.ArgumentParser(description="Sequentially detonate Lexar training archives in isolated Docker.")
    parser.add_argument("--data-root", type=Path, default=DEFAULT_DATA_ROOT)
    parser.add_argument("--limit", type=int, default=0, help="Max samples per class (0 = all).")
    parser.add_argument("--only", choices=("all", "clean", "malicious"), default="all")
    parser.add_argument("--clean-manifest", type=str, default="", help="Override clean manifest filename (defaults to manifest_clean_sdist.jsonl if present).")
    parser.add_argument("--out-csv", type=str, default="real_features.csv", help="Output CSV filename inside data-root.")
    parser.add_argument("--packages", type=str, default="", help="Optional comma-separated package_name filter.")
    parser.add_argument("--with-import", action="store_true", help="Also trace `import <pkg>` inside container after successful install.")
    parser.add_argument("--sinkhole", action="store_true", help="Run zero-egress in-container DNS/HTTP/TLS-SNI sinkhole before strace.")
    parser.add_argument("--cooldown", type=float, default=2.0, help="Seconds to pause between containers.")
    parser.add_argument("--timeout", type=int, default=50, help="Per-container timeout in seconds.")
    parser.add_argument("--keep-logs", action="store_true", help="Keep raw strace.log files on Lexar (default deletes after extracting features).")
    args = parser.parse_args()

    root = args.data_root.resolve()
    if not _is_under_mounted_lexar(root):
        print(f"ERROR: Refusing to run outside mounted /Volumes/Lexar ({root}).", file=sys.stderr)
        return 2

    csv_path = root / args.out_csv
    logs_root = root / "strace_logs"
    logs_root.mkdir(parents=True, exist_ok=True)
    done_shas = _load_done_shas(csv_path, with_import=args.with_import, sinkhole=args.sinkhole)

    seccomp_path = REPO_ROOT / "sandbox" / "deny.json"
    seccomp_arg = f"seccomp={seccomp_path}" if seccomp_path.exists() else None

    pkg_filter = {p.strip().lower() for p in args.packages.split(",") if p.strip()}
    samples: List[Dict[str, Any]] = []
    if args.only in ("all", "clean"):
        sdist_manifest = root / "manifest_clean_sdist.jsonl"
        if args.clean_manifest:
            clean_manifest = root / args.clean_manifest
        elif sdist_manifest.exists():
            clean_manifest = sdist_manifest
        else:
            clean_manifest = root / "manifest_clean.jsonl"
        print(f"Using clean manifest: {clean_manifest.name}")
        clean = _load_manifest(clean_manifest)
        if pkg_filter:
            clean = [s for s in clean if s.get("package_name", "").lower() in pkg_filter]
        samples.extend(clean[: args.limit] if args.limit > 0 else clean)
    if args.only in ("all", "malicious"):
        mal = _load_manifest(root / "manifest_malicious.jsonl")
        if pkg_filter:
            mal = [s for s in mal if s.get("package_name", "").lower() in pkg_filter]
        samples.extend(mal[: args.limit] if args.limit > 0 else mal)

    print(f"Detonation batch: {len(samples)} samples -> {csv_path} (resumed={len(done_shas)} done)")
    print(f"Container caps: --network none | 512m RAM | 0.25 CPU | 100 PIDs | cooldown={args.cooldown}s")
    print("=" * 68)

    for idx, sample in enumerate(samples, 1):
        sha = sample.get("sha256", "")
        label = "MAL" if int(sample.get("label", 0)) == 1 else "CLN"
        pkg = sample.get("package_name", "unknown")
        if sha and sha in done_shas:
            print(f"[{idx}/{len(samples)}] SKIP {label} {pkg} (already in CSV)")
            continue

        run_dir = logs_root / f"{label}_{sha[:12]}"
        t0 = time.monotonic()
        run_res = _run_container(
            sample,
            run_dir,
            timeout_s=args.timeout,
            seccomp_arg=seccomp_arg,
            with_import=args.with_import,
            sinkhole=args.sinkhole,
        )
        if run_res.get("rc") == 125:
            print(f"[{idx}/{len(samples)}] ERR {label} {pkg}: docker rc=125 {run_res.get('stderr', '').strip()}")
            continue
        row = _extract_row(sample, run_dir / "strace.log", run_res)
        row["probe_mode"] = _probe_mode_string(args.with_import, args.sinkhole)
        _append_csv_row(csv_path, row)
        if not args.keep_logs and run_dir.exists():
            shutil.rmtree(run_dir, ignore_errors=True)
        dur = time.monotonic() - t0
        imp_note = f" | imp_ev={row['import_events']} imp_v={row['import_verdict']} imp_r={row['import_rules'] or '-'}" if args.with_import else ""
        sh_note = (
            f" | sh_dns={row['sinkhole_dns_queries']} http={row['sinkhole_http_hits']} tls={row['sinkhole_tls_hits']} dom={row['sinkhole_domains'] or '-'}"
            if args.sinkhole
            else ""
        )
        print(
            f"[{idx}/{len(samples)}] {label} {pkg:24s} fmt={row['install_format']:14s} "
            f"rc={row['container_rc']:3d} ev={row['event_count']:5d} "
            f"verdict={row['verdict_state']:12s} rules={row['evidence_rules'] or '-'}{imp_note}{sh_note} ({dur:.1f}s)",
            flush=True,
        )
        time.sleep(args.cooldown)

    print("=" * 68)
    print(f"Saved numeric CSV: {csv_path}")
    print("You can now quit Docker Desktop to reclaim swap/RAM before Step 3 (Google Colab).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
