"""
Quantitative strace vs --engine=ebpf normalized parity comparator and formatter.

Compares normalized shared-hook invariants across `parse_strace_log()` and
`map_ebpf_to_parsed_data()` outputs while documenting known architectural deltas
between full strace tracing and TraceTree's 7-hook cgroup-scoped eBPF collector.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

DOCUMENTED_DELTAS: List[Dict[str, str]] = [
    {
        "id": "syscall_hook_coverage",
        "summary": "strace parses 30+ syscalls (read, write, mmap, mprotect, dup2, etc.); eBPF traces 7 kernel hooks (execve, openat, connect, ptrace, fork, exit, lost).",
    },
    {
        "id": "sys_enter_retval_attempt",
        "summary": "eBPF openat and connect probes capture sys_enter (retval=None, attempt=True), whereas strace records completed syscall return values.",
    },
    {
        "id": "buffer_truncation_caps",
        "summary": "eBPF enforces fixed V1 bounds (255B path/filename, 511B argv, 8 args max, 107B unix_path) with TRACETREE_FLAG_TRUNCATED; strace uses -s 1000.",
    },
    {
        "id": "pre_exec_runtime_init",
        "summary": "eBPF captures cgroup events prior to first execve (e.g. runc:[2:INIT] phase='pre_exec'); strace filters root_wrapper infrastructure PIDs.",
    },
    {
        "id": "network_destinations_schema",
        "summary": "strace stores dict entries {'ip', 'port', 'category', ...} in network_destinations; eBPF stores 'ip:port' strings.",
    },
    {
        "id": "destination_category_mapping",
        "summary": "strace classifies loopback/private/metadata/non-standard ports as category='suspicious'; eBPF emits 'cloud_metadata'/'loopback'/'private'/'public'/'unix', affecting graph stats['suspicious_network_count'].",
    },
    {
        "id": "openat_benign_suppression",
        "summary": "strace suppresses BENIGN_PATH_PREFIXES/BENIGN_PATH_SUBSTRINGS before scoring openat severity=8.0 and resolves dfd via -yy; eBPF reports raw dfd and path.",
    },
    {
        "id": "exit_group_classification",
        "summary": "monitor.parser classifies strace exit/exit_group as type='other' (yielding strace_counts['exit_count'] == 0), whereas eBPF emits explicit type='exit' events.",
    },
]


def _extract_verdict_tuple(verdict: Any) -> Optional[Tuple[bool, float]]:
    if verdict is None:
        return None
    if hasattr(verdict, "is_malicious") and hasattr(verdict, "risk_score"):
        return bool(verdict.is_malicious), float(verdict.risk_score)
    if isinstance(verdict, (tuple, list)) and len(verdict) >= 2:
        return bool(verdict[0]), float(verdict[1])
    if isinstance(verdict, dict) and "is_malicious" in verdict:
        return bool(verdict["is_malicious"]), float(verdict.get("risk_score", 0.0))
    return None


def _normalize_endpoint(dest: Any) -> Optional[str]:
    if isinstance(dest, dict):
        ip = str(dest.get("ip", "")).strip()
        port = dest.get("port")
        if not ip:
            return None
        if port is not None and str(port) != "":
            port_s = str(port).strip()
            if port_s.lower().startswith("0x"):
                try:
                    port_s = str(int(port_s, 16))
                except ValueError:
                    pass
            host = f"[{ip}]" if (":" in ip and not (ip.startswith("[") and ip.endswith("]"))) else ip
            return f"{host}:{port_s}"
        return ip
    if isinstance(dest, str):
        val = dest.strip()
        return val or None
    return None


def _is_sensitive_candidate(path: str) -> bool:
    try:
        from monitor.utils import is_sensitive_path

        return is_sensitive_path(path)
    except Exception:
        return any(tok in path for tok in ("/etc/passwd", "/etc/shadow", ".ssh/", ".aws/", ".env"))


def normalize_parsed_data(
    parsed_data: Dict[str, Any],
    engine: str,
    exclude_pre_exec: bool = True,
) -> Dict[str, Any]:
    """Normalize strace or ebpf parsed_data into comparable shared-hook invariants."""
    events = parsed_data.get("events", []) or []
    processes = parsed_data.get("processes", {}) or {}

    execve_count = 0
    openat_count = 0
    connect_count = 0
    fork_count = 0
    exit_count = 0
    ptrace_count = 0
    lost_count = 0
    pre_exec_count = 0

    execve_binaries: Set[str] = set()
    execve_basenames: Set[str] = set()
    absolute_openat_paths: Set[str] = set()
    sensitive_paths: Set[str] = set()
    connect_endpoints: Set[str] = set()

    for evt in events:
        phase = evt.get("phase")
        if engine == "ebpf" and phase == "pre_exec":
            pre_exec_count += 1
            if exclude_pre_exec:
                continue

        etype = evt.get("type", "")
        target = str(evt.get("target", "") or "")
        details = evt.get("details") if isinstance(evt.get("details"), dict) else {}

        if etype == "execve":
            execve_count += 1
            if target:
                execve_binaries.add(target)
                execve_basenames.add(os.path.basename(target))
        elif etype == "openat":
            openat_count += 1
            if target.startswith("/"):
                absolute_openat_paths.add(target)
            is_unresolved = bool(
                details.get("relative_unresolved")
                or target.startswith("relative to fd ")
                or target.startswith("relative to cwd:")
                or target.startswith("relative_unresolved_fd")
            )
            if target and not is_unresolved:
                if details.get("sensitive") or _is_sensitive_candidate(target):
                    sensitive_paths.add(target)
        elif etype == "connect":
            connect_count += 1
            ep = _normalize_endpoint(target)
            if ep:
                connect_endpoints.add(ep)
        elif etype in ("fork", "clone", "vfork"):
            fork_count += 1
        elif etype == "exit":
            exit_count += 1
        elif etype == "ptrace":
            ptrace_count += 1
        elif etype == "lost":
            lost_count += 1

    for dest in parsed_data.get("network_destinations", []) or []:
        ep = _normalize_endpoint(dest)
        if ep:
            connect_endpoints.add(ep)

    return {
        "engine": engine,
        "process_count": len(processes),
        "total_events": len(events),
        "pre_exec_events_excluded": pre_exec_count if exclude_pre_exec else 0,
        "execve_count": execve_count,
        "openat_count": openat_count,
        "connect_count": connect_count,
        "fork_count": fork_count,
        "exit_count": exit_count,
        "ptrace_count": ptrace_count,
        "lost_count": lost_count,
        "execve_binaries": sorted(execve_binaries),
        "execve_basenames": sorted(execve_basenames),
        "absolute_openat_paths": sorted(absolute_openat_paths),
        "sensitive_paths": sorted(sensitive_paths),
        "connect_endpoints": sorted(connect_endpoints),
        "flags": sorted(str(f) for f in (parsed_data.get("flags", []) or [])),
        "total_severity_score": float(parsed_data.get("total_severity_score", 0.0)),
    }


def _set_comparison(strace_items: Iterable[str], ebpf_items: Iterable[str]) -> Dict[str, Any]:
    s_set = set(strace_items)
    e_set = set(ebpf_items)
    inter = sorted(s_set & e_set)
    strace_only = sorted(s_set - e_set)
    ebpf_only = sorted(e_set - s_set)
    recall = (len(inter) / len(s_set)) if s_set else 1.0
    jaccard = (len(inter) / len(s_set | e_set)) if (s_set or e_set) else 1.0
    return {
        "intersection": inter,
        "strace_only": strace_only,
        "ebpf_only": ebpf_only,
        "recall_ebpf_over_strace": round(recall, 4),
        "jaccard": round(jaccard, 4),
    }


def compare_strace_vs_ebpf(
    strace_parsed: Dict[str, Any],
    ebpf_parsed: Dict[str, Any],
    strace_verdict: Any = None,
    ebpf_verdict: Any = None,
    exclude_pre_exec: bool = True,
) -> Dict[str, Any]:
    """
    Compare parsed outputs (and optional verdicts) from strace and eBPF engines.
    Returns quantitative counts, shared-set overlap/recall metrics, verdict parity,
    and documented architectural deltas.
    """
    s_norm = normalize_parsed_data(strace_parsed, "strace", exclude_pre_exec=False)
    e_norm = normalize_parsed_data(ebpf_parsed, "ebpf", exclude_pre_exec=exclude_pre_exec)

    s_ver = _extract_verdict_tuple(strace_verdict)
    e_ver = _extract_verdict_tuple(ebpf_verdict)
    verdict_match = None
    if s_ver is not None and e_ver is not None:
        verdict_match = s_ver[0] == e_ver[0]

    deltas: List[Dict[str, Any]] = []
    for base_delta in DOCUMENTED_DELTAS:
        entry = dict(base_delta)
        did = base_delta["id"]
        if did == "syscall_hook_coverage":
            entry["observed"] = {
                "strace_total_events": s_norm["total_events"],
                "ebpf_total_events": e_norm["total_events"],
            }
        elif did == "pre_exec_runtime_init":
            entry["observed"] = {
                "ebpf_pre_exec_events_excluded": e_norm["pre_exec_events_excluded"],
            }
        elif did == "network_destinations_schema":
            s_dests = strace_parsed.get("network_destinations", []) or []
            e_dests = ebpf_parsed.get("network_destinations", []) or []
            entry["observed"] = {
                "strace_elem_type": type(s_dests[0]).__name__ if s_dests else "empty",
                "ebpf_elem_type": type(e_dests[0]).__name__ if e_dests else "empty",
            }
        deltas.append(entry)

    return {
        "strace_counts": {
            "process_count": s_norm["process_count"],
            "execve_count": s_norm["execve_count"],
            "openat_count": s_norm["openat_count"],
            "connect_count": s_norm["connect_count"],
            "fork_count": s_norm["fork_count"],
            "exit_count": s_norm["exit_count"],
            "ptrace_count": s_norm["ptrace_count"],
            "total_events": s_norm["total_events"],
        },
        "ebpf_counts": {
            "process_count": e_norm["process_count"],
            "execve_count": e_norm["execve_count"],
            "openat_count": e_norm["openat_count"],
            "connect_count": e_norm["connect_count"],
            "fork_count": e_norm["fork_count"],
            "exit_count": e_norm["exit_count"],
            "ptrace_count": e_norm["ptrace_count"],
            "lost_count": e_norm["lost_count"],
            "total_events": e_norm["total_events"],
            "pre_exec_events_excluded": e_norm["pre_exec_events_excluded"],
        },
        "shared_sets": {
            "execve_binaries": _set_comparison(
                s_norm["execve_binaries"], e_norm["execve_binaries"]
            ),
            "execve_basenames": _set_comparison(
                s_norm["execve_basenames"], e_norm["execve_basenames"]
            ),
            "sensitive_paths": _set_comparison(
                s_norm["sensitive_paths"], e_norm["sensitive_paths"]
            ),
            "absolute_openat_paths": _set_comparison(
                s_norm["absolute_openat_paths"], e_norm["absolute_openat_paths"]
            ),
            "connect_endpoints": _set_comparison(
                s_norm["connect_endpoints"], e_norm["connect_endpoints"]
            ),
        },
        "verdict_match": verdict_match,
        "strace_verdict": (
            {"is_malicious": s_ver[0], "risk_score": s_ver[1]} if s_ver else None
        ),
        "ebpf_verdict": (
            {"is_malicious": e_ver[0], "risk_score": e_ver[1]} if e_ver else None
        ),
        "documented_deltas": deltas,
    }


def format_parity_report(report: Dict[str, Any], fmt: str = "markdown") -> str:
    """Format a parity report dict as Markdown or JSON."""
    if fmt == "json":
        return json.dumps(report, indent=2, default=str)

    s_c = report["strace_counts"]
    e_c = report["ebpf_counts"]
    sets = report["shared_sets"]
    lines = [
        "# TraceTree strace vs eBPF Parity Report",
        "",
        "## Counts",
        "| Metric | strace | ebpf |",
        "|--------|-------:|-----:|",
    ]
    for metric in (
        "process_count",
        "execve_count",
        "openat_count",
        "connect_count",
        "fork_count",
        "exit_count",
        "ptrace_count",
        "total_events",
    ):
        lines.append(f"| {metric} | {s_c.get(metric, 0)} | {e_c.get(metric, 0)} |")

    lines.extend([
        "",
        "## Shared-Set Recall & Overlap",
        "| Dimension | Intersection | strace-only | ebpf-only | Recall (ebpf/strace) |",
        "|-----------|-------------:|------------:|----------:|---------------------:|",
    ])
    for key in (
        "execve_binaries",
        "sensitive_paths",
        "absolute_openat_paths",
        "connect_endpoints",
    ):
        comp = sets[key]
        lines.append(
            f"| {key} | {len(comp['intersection'])} | {len(comp['strace_only'])} | "
            f"{len(comp['ebpf_only'])} | {comp['recall_ebpf_over_strace']:.2f} |"
        )

    lines.extend([
        "",
        f"## Verdict Match: `{report.get('verdict_match')}`",
        "",
        "## Documented Deltas",
    ])
    for delta in report.get("documented_deltas", []):
        lines.append(f"- **{delta['id']}**: {delta['summary']}")
    return "\n".join(lines)
