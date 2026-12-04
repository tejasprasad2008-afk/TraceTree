"""
Temporal execution analysis for TraceTree.

Detects time-based behavioral patterns from the ordered, timestamped
stream of parsed syscall events.

Usage:
    from monitor.timeline import detect_temporal_patterns

    patterns = detect_temporal_patterns(parsed_data)
    # Returns list of detected temporal patterns with evidence
"""

from typing import List, Dict, Any

from monitor.utils import BENIGN_BINARIES, KNOWN_SAFE_NETWORKS, is_external_connect, is_sensitive_path

# --------------------------------------------------------------------------- #
#  Temporal pattern definitions
#  Each pattern has:
#    - name: unique identifier
#    - description: human-readable summary
#    - severity: 1-10
#    - check_fn: function(events) -> list of matches
#
#  Each match has:
#    - pattern_name, severity, description
#    - start_time_ms, end_time_ms (relative to first event)
#    - time_window_ms: duration of the pattern
#    - evidence_events: list of event dicts that triggered the match
# --------------------------------------------------------------------------- #


def _is_sensitive_file(target: str) -> bool:
    """Check if a file path is sensitive."""
    return is_sensitive_path(target)


def _is_external_connect(event: Dict[str, Any]) -> bool:
    """Check if a connect event goes to an external (non-local, non-registry) destination."""
    return is_external_connect(event)


def _is_shell_execve(target: str) -> bool:
    """Check if an execve target is a shell binary."""
    return target in (
        "/bin/sh",
        "/bin/bash",
        "/bin/zsh",
        "/bin/dash",
        "/usr/bin/sh",
        "/usr/bin/bash",
    )


def _is_non_standard_execve(target: str) -> bool:
    """Check if an execve target is NOT a known benign binary."""
    return target not in BENIGN_BINARIES


def _format_time_window(start_ms: float, end_ms: float) -> str:
    """Format a time window in human-readable form."""
    if end_ms < 1000:
        return f"{start_ms:.0f}-{end_ms:.0f} ms"
    elif start_ms < 1000:
        return f"{start_ms:.0f} ms - {end_ms / 1000:.1f} s"
    return f"{start_ms / 1000:.1f} s - {end_ms / 1000:.1f} s"


# --------------------------------------------------------------------------- #
#  Pattern checkers
# --------------------------------------------------------------------------- #


def _check_credential_scan_then_exfil(
    events: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Detect: openat on sensitive file → connect external within 5 seconds.
    This is the classic credential theft pattern: read secrets, then exfiltrate.
    """
    matches: List[Dict[str, Any]] = []
    window_ms = 5000.0

    for i, e_read in enumerate(events):
        if e_read.get("phase") == "pre_exec":
            continue
        if e_read["type"] not in ("openat", "read", "write"):
            continue
        if not _is_sensitive_file(e_read.get("target", "")):
            continue

        # Look for a connect to external destination within the time window
        read_time = e_read.get("relative_ms", 0.0)
        for e_conn in events[i + 1 :]:
            if e_conn.get("relative_ms", 0.0) - read_time > window_ms:
                break  # Past the window
            if e_conn.get("phase") == "pre_exec":
                continue
            if _is_external_connect(e_conn):
                matches.append(
                    {
                        "pattern_name": "credential_scan_then_exfil",
                        "severity": 9,
                        "description": "Sensitive file read followed by external connection within 5s",
                        "start_time_ms": round(read_time, 2),
                        "end_time_ms": round(e_conn.get("relative_ms", 0.0), 2),
                        "time_window_ms": round(
                            e_conn.get("relative_ms", 0.0) - read_time, 2
                        ),
                        "evidence_events": [e_read, e_conn],
                    }
                )
                break  # One match per read event

    return matches


_RUNTIME_LOADER_PREFIXES = (
    "/etc/ld.so.",
    "/lib/",
    "/lib64/",
    "/usr/lib/",
    "/usr/lib64/",
    "/usr/share/locale/",
    "/dev/null",
    "/proc/filesystems",
)


def _check_rapid_file_enumeration(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Detect: 50+ non-loader openat/read calls within 1 second.
    This is typical scanning behavior — malware probing for credentials/configs.
    Excludes pre_exec runtime-init events and standard dynamic-linker/locale loads.
    """
    matches: List[Dict[str, Any]] = []
    window_ms = 1000.0
    threshold = 50  # pip reads 300+ stdlib files; 10 caused constant false positives

    openat_events = [
        e for e in events
        if e["type"] in ("openat", "read")
        and e.get("phase") != "pre_exec"
        and not str(e.get("target", "")).startswith(_RUNTIME_LOADER_PREFIXES)
    ]
    if len(openat_events) < threshold:
        return matches

    # Sliding window: for each event, count openat events within the next 1 second
    for i, start_evt in enumerate(openat_events):
        start_time = start_evt.get("relative_ms", 0.0)
        window_events = [start_evt]
        for e in openat_events[i + 1 :]:
            if e.get("relative_ms", 0.0) - start_time > window_ms:
                break
            window_events.append(e)

        if len(window_events) >= threshold:
            end_time = window_events[-1].get("relative_ms", 0.0)
            matches.append(
                {
                    "pattern_name": "rapid_file_enumeration",
                    "severity": 7,
                    "description": f"{len(window_events)} file accesses within 1 second (scanning behavior)",
                    "start_time_ms": round(start_time, 2),
                    "end_time_ms": round(end_time, 2),
                    "time_window_ms": round(end_time - start_time, 2),
                    "evidence_events": (
                        window_events[:5]
                        + [{"_summary": f"... and {len(window_events) - 5} more"}]
                        if len(window_events) > 5
                        else window_events
                    ),
                }
            )
            break  # One match is enough

    return matches


def _get_spawn_binary(e: Dict[str, Any], pid_to_binary: Dict[str, str]) -> str:
    """Resolve the executable binary associated with a spawn or execve event."""
    target = str(e.get("target", "")).strip()
    if target.startswith("/") and not target.startswith("/dev/") and not target.startswith("child_pid="):
        return target

    details = e.get("details", {})
    if isinstance(details, dict):
        if details.get("binary"):
            return str(details["binary"])
        child_tgid = str(details.get("child_tgid", "")).strip()
        if child_tgid and child_tgid in pid_to_binary:
            return pid_to_binary[child_tgid]

    if "child_pid=" in target:
        child_id = target.split("child_pid=")[-1].strip()
        if child_id in pid_to_binary:
            return pid_to_binary[child_id]
        if "_" in child_id:
            base_id = child_id.split("_")[0]
            if base_id in pid_to_binary:
                return pid_to_binary[base_id]

    if e.get("type") == "execve" and target:
        return target

    pid_str = str(e.get("pid", "")).strip()
    if pid_str and pid_str in pid_to_binary:
        return pid_to_binary[pid_str]

    return ""


def _check_burst_process_spawn(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Detect burst process spawning:
      - Old threshold: 5+ spawns within 2 seconds.
      - New threshold: 15+ spawns within 2 seconds (generic flood / fork bomb), OR
        5+ spawns within 2 seconds whose binaries are all outside BENIGN_BINARIES.
    Fork bombs, rapid process spawning for privilege escalation or resource exhaustion.
    """
    matches: List[Dict[str, Any]] = []
    window_ms = 2000.0
    flood_threshold = 15
    suspicious_threshold = 5

    # Index execve targets by process id to resolve binary for child spawns
    pid_to_binary: Dict[str, str] = {}
    for e in events:
        if e.get("phase") == "pre_exec":
            continue
        if e.get("type") == "execve":
            bin_path = str(e.get("target", "")).strip()
            if bin_path:
                pid_str = str(e.get("pid", "")).strip()
                if pid_str:
                    pid_to_binary[pid_str] = bin_path
                    if "_" in pid_str:
                        pid_to_binary[pid_str.split("_")[0]] = bin_path

    # Count each child spawn once (fork/clone/vfork), excluding pre_exec runtime-init.
    spawn_events = [
        e for e in events
        if e.get("phase") != "pre_exec"
        and e.get("type") in ("clone", "fork", "vfork")
    ]
    # If no fork/clone/vfork events exist in stream, fall back to execve events
    if not spawn_events:
        spawn_events = [
            e for e in events
            if e.get("phase") != "pre_exec"
            and e.get("type") == "execve"
        ]

    if len(spawn_events) < suspicious_threshold:
        return matches

    for i, start_evt in enumerate(spawn_events):
        start_time = start_evt.get("relative_ms", 0.0)
        window_events = [start_evt]
        for e in spawn_events[i + 1 :]:
            if e.get("relative_ms", 0.0) - start_time > window_ms:
                break
            window_events.append(e)

        # Condition 1: 15+ spawns within 2 seconds (generic flood / fork bomb)
        if len(window_events) >= flood_threshold:
            end_time = window_events[-1].get("relative_ms", 0.0)
            matches.append(
                {
                    "pattern_name": "burst_process_spawn",
                    "severity": 7,
                    "description": f"{len(window_events)} process spawns within 2 seconds",
                    "start_time_ms": round(start_time, 2),
                    "end_time_ms": round(end_time, 2),
                    "time_window_ms": round(end_time - start_time, 2),
                    "evidence_events": window_events,
                }
            )
            break

        # Condition 2: 5+ spawns within 2 seconds whose binaries are all outside BENIGN_BINARIES
        non_benign_events = [
            e for e in window_events
            if _get_spawn_binary(e, pid_to_binary) not in BENIGN_BINARIES
        ]
        if len(non_benign_events) >= suspicious_threshold:
            start_t = non_benign_events[0].get("relative_ms", 0.0)
            end_t = non_benign_events[-1].get("relative_ms", 0.0)
            matches.append(
                {
                    "pattern_name": "burst_process_spawn",
                    "severity": 7,
                    "description": f"{len(non_benign_events)} process spawns outside benign list within 2 seconds",
                    "start_time_ms": round(start_t, 2),
                    "end_time_ms": round(end_t, 2),
                    "time_window_ms": round(end_t - start_t, 2),
                    "evidence_events": non_benign_events,
                }
            )
            break

    return matches


def _check_delayed_payload(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Detect: significant gap (>10s) then sudden burst of suspicious activity.
    Dropper behavior — the payload waits before executing malicious actions.
    """
    matches: List[Dict[str, Any]] = []
    gap_threshold_ms = 10000.0  # 10 seconds

    if len(events) < 3:
        return matches

    # Find gaps between consecutive events
    for i in range(1, len(events)):
        prev_time = events[i - 1].get("relative_ms", 0.0)
        curr_time = events[i].get("relative_ms", 0.0)
        gap = curr_time - prev_time

        if gap > gap_threshold_ms:
            # Look for suspicious activity after the gap
            post_gap_events = events[i:]
            suspicious_count = 0
            burst_events = []
            for e in post_gap_events[:20]:  # Check first 20 events after gap
                e_sev = e.get("severity", 0.0)
                if e_sev >= 5.0:
                    suspicious_count += 1
                    burst_events.append(e)

            if suspicious_count >= 2:
                end_time = (
                    burst_events[-1].get("relative_ms", 0.0)
                    if burst_events
                    else curr_time
                )
                matches.append(
                    {
                        "pattern_name": "delayed_payload",
                        "severity": 8,
                        "description": f"{suspicious_count} suspicious events after {gap / 1000:.1f}s gap (dropper behavior)",
                        "start_time_ms": round(prev_time, 2),
                        "end_time_ms": round(end_time, 2),
                        "time_window_ms": round(gap + (end_time - curr_time), 2),
                        "evidence_events": [events[i - 1]] + burst_events[:5],
                    }
                )
                break  # One match is enough

    return matches


def _check_connect_then_shell(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Detect: connect external → execve /bin/sh within 3 seconds.
    Classic reverse shell setup: connect to attacker, then spawn shell.
    """
    matches: List[Dict[str, Any]] = []
    window_ms = 3000.0

    for i, e_conn in enumerate(events):
        if not _is_external_connect(e_conn):
            continue

        conn_time = e_conn.get("relative_ms", 0.0)
        for e_exec in events[i + 1 :]:
            if e_exec.get("relative_ms", 0.0) - conn_time > window_ms:
                break
            if e_exec["type"] == "execve" and _is_shell_execve(
                e_exec.get("target", "")
            ):
                matches.append(
                    {
                        "pattern_name": "connect_then_shell",
                        "severity": 10,
                        "description": "External connection followed by shell execution within 3s",
                        "start_time_ms": round(conn_time, 2),
                        "end_time_ms": round(e_exec.get("relative_ms", 0.0), 2),
                        "time_window_ms": round(
                            e_exec.get("relative_ms", 0.0) - conn_time, 2
                        ),
                        "evidence_events": [e_conn, e_exec],
                    }
                )
                break

    return matches


# --------------------------------------------------------------------------- #
#  Public API
# --------------------------------------------------------------------------- #

# All pattern checkers in order of severity (highest first)
_PATTERN_CHECKERS = [
    _check_connect_then_shell,  # severity 10
    _check_credential_scan_then_exfil,  # severity 9
    _check_delayed_payload,  # severity 8
    _check_rapid_file_enumeration,  # severity 7
    _check_burst_process_spawn,  # severity 7
]


def detect_temporal_patterns(parsed_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Analyze the ordered, timestamped event stream for temporal patterns.

    Args:
        parsed_data: Output of ``monitor.parser.parse_strace_log()``.
                     Events must have ``relative_ms`` fields (set by parser
                     when strace was run with ``-t`` flag).

    Returns:
        List of detected temporal pattern dicts, sorted by severity descending.
        Each dict has:
          - pattern_name: str
          - severity: int (1-10)
          - description: str
          - start_time_ms: float
          - end_time_ms: float
          - time_window_ms: float
          - evidence_events: List[Dict]
    """
    events = [
        e for e in parsed_data.get("events", [])
        if e.get("phase") != "pre_exec"
    ]
    if not events:
        return []

    # Sort events by sequence_id to ensure correct temporal order
    events_sorted = sorted(events, key=lambda e: e.get("sequence_id", 0))

    all_matches: List[Dict[str, Any]] = []
    for checker in _PATTERN_CHECKERS:
        all_matches.extend(checker(events_sorted))

    # Sort by severity descending, then by start time
    all_matches.sort(key=lambda m: (-m["severity"], m["start_time_ms"]))
    return all_matches


def summarize_patterns(patterns: List[Dict[str, Any]]) -> str:
    """
    Produce a human-readable summary of detected temporal patterns.

    Returns a multi-line string suitable for display in the CLI.
    """
    if not patterns:
        return "No temporal patterns detected."

    lines = []
    for p in patterns:
        sev = p["severity"]
        sev_icon = "🔴" if sev >= 8 else "🟡" if sev >= 5 else "🟢"
        time_str = _format_time_window(p["start_time_ms"], p["end_time_ms"])
        lines.append(f"{sev_icon} [bold]{p['pattern_name']}[/] (severity {sev}/10)")
        lines.append(f"   [dim]Window: {time_str} — {p['description']}[/]")
        lines.append("")

    return "\n".join(lines)
