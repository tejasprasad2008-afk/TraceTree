import re
from typing import List, Dict, Any, Optional
from pathlib import Path
from monitor.utils import BENIGN_BINARIES, KNOWN_SAFE_NETWORKS, is_sensitive_path

# --------------------------------------------------------------------------- #
#  Syscall severity weights
#  Higher number = more likely to be part of a malicious chain.
#  A value of 0 means "benign in isolation" but still tracked.
# --------------------------------------------------------------------------- #

SEVERITY_WEIGHTS: Dict[str, float] = {
    # Process execution — critical when target is suspicious
    "execve": 1.0,
    "clone": 0.5,
    "fork": 0.5,
    "vfork": 0.5,
    # Network — severity set by per-syscall handlers; these defaults are 0.0
    # so that benign TCP sockets/connects don't accumulate total_severity.
    # The socket handler raises to 5.0 for SOCK_RAW; connect uses _classify_destination.
    "connect": 0.0,
    "sendto": 0.0,
    "socket": 0.0,
    # File access — high for sensitive paths
    "openat": 0.0,
    "read": 0.0,
    "write": 0.0,
    # Privilege / persistence
    "chmod": 0.5,
    "chown": 0.5,
    # Cleanup / anti-forensics
    "unlink": 0.0,
    "unlinkat": 0.0,
    # Memory (code injection vector)
    "mmap": 0.0,
    "mprotect": 0.0,
    "madvise": 0.0,
    # DNS resolution
    "getaddrinfo": 0.0,
    # Environment / user info
    "getuid": 0.0,
    "geteuid": 0.0,
    "getcwd": 0.0,
    # Pipes / IPC (used in C2)
    "pipe": 0.0,
    "pipe2": 0.0,
    "dup2": 0.5,
    # ===== Phase 1: Critical missing syscalls =====
    # Code injection detection
    "ptrace": 9.0,
    # In-memory executable creation (common malware evasion)
    "memfd_create": 9.0,
    # Process control (sleep, hide, persistence)
    "prctl": 6.0,
    # Sandbox evasion via syscall filtering
    "seccomp": 8.0,
    # Device manipulation, TTY tricks
    "ioctl": 3.0,
    # Kernel module loading
    "init_module": 10.0,
    "finit_module": 10.0,
    # eBPF injection
    "bpf": 9.0,
}


# Paths that are clearly benign when accessed during an install.
BENIGN_PATH_PREFIXES = (
    "/usr/lib/python",
    "/usr/local/lib/python",
    "/usr/local/lib/node",
    "/usr/lib/node",
    "/tmp/",
    "/var/cache",
    "/home/node",
    "/root/.cache",
    "/root/.npm",
    "/root/.local",
    "/usr/include",
    "/usr/share",
    "/proc/",
    "/sys/",
    "/etc/ld.so",
    "/etc/gai",
    "/etc/hostname",
    "/etc/resolv",
    "/etc/nsswitch",
    "/etc/hosts",
    # Common pip/conda/virtualenv installation paths not in the list above
    "/opt/conda",
    "/opt/homebrew",
    "/opt/venv",
    "/usr/local/bin/pip",
    "/usr/bin/pip",
)

# Benign substrings — paths containing these are pip/setuptools internals
# and should never be flagged as sensitive file access regardless of prefix.
BENIGN_PATH_SUBSTRINGS = (
    "_distutils_hack",
    "distutils",
    "setuptools",
    "site-packages/pip",
    "site-packages/_pip",
    "SETUPTOOLS_USE_DISTUTILS",
    "pip/_internal",
    "pip/utils",
)


# Suspicious destinations — these always raise an alert.
SUSPICIOUS_DEST_PATTERNS = [
    re.compile(r"^169\.254\."),  # cloud metadata endpoint
    re.compile(r"^0\.0\.0\.0$"),
    re.compile(r"^255\."),
    re.compile(r"^127\."),         # loopback from container is unusual
    re.compile(r"^10\."),          # private IP from container
    re.compile(r"^172\.(1[6-9]|2[0-9]|3[01])\."),  # private IP from container
    re.compile(r"^192\.168\."),    # private IP from container
]


# Known C2 / exfiltration ports.
SUSPICIOUS_PORTS = frozenset([
    4444, 4445, 5555, 8888, 9999, 1337, 31337, 1234, 6666, 6667, 6697,
    8443, 1080, 9001, 9030,
])

# --------------------------------------------------------------------------- #
#  Multi-line strace reassembly
#  strace wraps long lines like:
#    1234 openat(AT_FDCWD, "/very/long/...", O_RDONLY
#    ) = 3
#  We need to join continuation lines until we see " = <result>".
# --------------------------------------------------------------------------- #

_RETURN_RE = re.compile(r"\)\s*=\s*(.+)$")

_START_RE = re.compile(
    r"^\s*(\d+\s+)?"                      # optional bare pid first
    r"(\d{2}:\d{2}:\d{2}(?:\.\d+)?)?\s*"   # optional timestamp, decimal optional
    r"(?:\[\s*\d+\s*\]\s*)?"       # optional [pid] bracketed
    r"[a-zA-Z_]\w*\("                       # syscall name + paren
)


def _reassemble_lines(lines: List[str]) -> List[str]:
    """
    Join strace continuation lines into complete syscall entries.

    Returns a list where each element is a single logical syscall line.
    """
    assembled: List[str] = []
    current_parts: List[str] = []

    for raw in lines:
        line = raw.rstrip("\n\r")
        if not line:
            continue

        # If we're not accumulating, check if this line starts a syscall.
        if not current_parts:
            if _START_RE.match(line):
                current_parts.append(line)
                # If this single line already has the return value, emit it immediately
                if _RETURN_RE.search(line):
                    assembled.append(" ".join(current_parts))
                    current_parts = []
            # If it doesn't start a syscall, skip it (strace header, summary, etc.)
            continue

        # We're in the middle of a multi-line entry — keep appending.
        current_parts.append(line)

        # If this line contains the return value, the entry is complete.
        if _RETURN_RE.search(line):
            assembled.append(" ".join(current_parts))
            current_parts = []

    # If a syscall was never terminated with " = ...", emit what we have
    # (happens if strace was killed mid-syscall).
    if current_parts:
        assembled.append(" ".join(current_parts))

    return assembled


# --------------------------------------------------------------------------- #
#  Main parser
# --------------------------------------------------------------------------- #

# Matches:  [pid] syscall_name(args
# With strace -t, lines are prefixed with:  HH:MM:SS.ffffff  [pid] syscall(...)
# The timestamp part is optional (backward compat with un-timestamped logs).
_LINE_RE = re.compile(
    r"""^\s*
        (\d+\s+)?                      # optional bare pid first (non-bracketed)
        (\d{2}:\d{2}:\d{2}(?:\.\d+)?)?\s*   # optional timestamp, decimal optional
        (?:\[\s*(\d+)\s*\]\s*)?       # optional [pid bracketed]
        ([a-zA-Z_]\w*)                 # syscall name
        \((.*)                         # opening paren + rest of args
    """,
    re.VERBOSE,
)

# Matches the return value at the end:  ) = <result>
# Also captures the trailing part after ") =" for return value extraction.
_RET_RE = re.compile(r"\)\s*=\s*(-?\d+)\s*$")
_RET_SUFFIX_RE = re.compile(r"^\)\s*=\s*(-?\d+)")
_FD_PATH_ANNOT_RE = re.compile(r"^\s*\d+<(/[^>]*)>")
_OPENAT_FLAGS_RE = re.compile(r',\s*"[^"]+"\s*,\s*([A-Z0-9_|]+)')
_EXECVE_ARGV_RE = re.compile(r',\s*\[([^\]]*)\]')
_QUOTED_TOKEN_RE = re.compile(r'"((?:\\.|[^"\\])*)"')


def _extract_strace_retval(args_raw: str) -> Optional[int]:
    """Extract numeric return value after the syscall's closing ')' outside quotes and fd annotations."""
    in_quotes = False
    escaped = False
    angle_depth = 0
    paren_depth = 0
    for idx, ch in enumerate(args_raw):
        if in_quotes:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_quotes = False
            continue
        if ch == '"':
            in_quotes = True
        elif ch == "<":
            angle_depth += 1
        elif ch == ">" and angle_depth > 0:
            angle_depth -= 1
        elif angle_depth == 0:
            if ch == "(":
                paren_depth += 1
            elif ch == ")":
                if paren_depth == 0:
                    match = _RET_SUFFIX_RE.match(args_raw[idx:])
                    return int(match.group(1)) if match else None
                paren_depth -= 1
    return None


def _extract_execve_argv(args_raw: str) -> str:
    """Extract space-joined argv string from strace execve arguments."""
    match = _EXECVE_ARGV_RE.search(args_raw)
    if not match:
        return ""
    tokens = _QUOTED_TOKEN_RE.findall(match.group(1))
    return " ".join(tokens)


def _classify_destination(ip: str, port: Optional[str] = None) -> Dict[str, Any]:
    """
    Classify a network destination by IP and port.

    Returns:
        {
            "ip": str,
            "port": str or None,
            "category": str,          # "safe_registry" | "known_benign" | "suspicious" | "unknown"
            "risk_score": float,       # 0.0 - 10.0
            "notes": List[str],        # human-readable reasons
        }
    """
    notes: List[str] = []
    category = "unknown"
    risk: float = 3.0  # default: unknown network activity gets a moderate score

    # Check port upfront so local/private DNS lookups (e.g. Docker 192.168.65.7:53
    # or 127.0.0.11:53) are not mislabeled as private-IP lateral movement.
    try:
        port_str = port or ""
        port_num = int(port_str, 16) if port_str.lower().startswith("0x") else int(port_str) if port_str else 0
    except ValueError:
        port_num = 0

    # Check against suspicious patterns first.
    for pat in SUSPICIOUS_DEST_PATTERNS:
        if pat.match(ip):
            if port_num == 53 and ip.startswith(("10.", "127.", "172.", "192.168.")):
                category = "dns_lookup"
                risk = 4.0
                notes.append("DNS resolution attempt to local/private resolver (port 53)")
                break
            category = "suspicious"
            risk = 8.0
            if ip.startswith("169.254"):
                notes.append("Cloud metadata endpoint (169.254.x.x) — common C2/exfil target")
            elif ip.startswith("127."):
                notes.append("Loopback connection — may indicate local service abuse")
            elif ip.startswith(("10.", "172.", "192.168.")):
                notes.append("Private IP range from container — unusual, possible lateral movement")
            break

    # Check known safe registries.
    if category == "unknown":
        for prefix in KNOWN_SAFE_NETWORKS:
            if ip.startswith(prefix):
                category = "safe_registry"
                risk = 0.0
                notes.append("Known package registry / CDN endpoint")
                break

    if port_num in SUSPICIOUS_PORTS:
        if category == "unknown":
            category = "suspicious"
            risk = 9.0
        else:
            risk = max(risk, 8.5)
        notes.append(f"Suspicious port {port_num}")

    # Port 443/80 to unknown public IPs should be tracked as external unknown.
    if category == "unknown":
        # Treat private and loopback ranges separately from public IPs.
        if port_num in (80, 443) and not ip.startswith(("10.", "127.", "172.", "192.168.")):
            category = "external_unknown"
            risk = 6.0
            notes.append("Public web service on standard port to unknown host")
        elif port_num not in (80, 443) and port_num != 0:
            category = "suspicious"
            risk = 8.0
            notes.append("Unknown host on non-standard port")

    return {
        "ip": ip,
        "port": port,
        "category": category,
        "risk_score": risk,
        "notes": notes,
    }


def _is_sensitive_path(filepath: str) -> bool:
    """Return True if the file path matches a sensitive file pattern."""
    return is_sensitive_path(filepath)


def _is_benign_path(filepath: str) -> bool:
    """Return True if the file path is clearly benign (stdlib / cache / system config)."""
    for prefix in BENIGN_PATH_PREFIXES:
        if filepath.startswith(prefix):
            return True
    if "libc.so" in filepath or "ld.so" in filepath or "/locale/" in filepath:
        return True
    return False


def _is_benign_binary(binary: str) -> bool:
    """Return True if the binary is expected during a normal install."""
    return binary in BENIGN_BINARIES


def parse_strace_log(log_path: str) -> Dict[str, Any]:
    """
    Parse a strace log generated by the sandbox.

    Handles:
    - Multi-line syscall entries (strace wraps long args across lines).
    - Optional [pid] prefix format.
    - Syscalls: clone, fork, vfork, execve, connect, openat, read,
      write, unlink, unlinkat, chmod, mmap, mprotect, sendto, socket,
      getaddrinfo, dup2, pipe, pipe2.

    Flags are context-aware:
    - connect to PyPI/npm is NOT flagged as suspicious.
    - connect to 169.254.x.x (cloud metadata), private IPs, or suspicious
      ports IS flagged.
    - openat of /etc/passwd, .ssh/, .env etc. IS flagged.
    - execve of unexpected binaries IS flagged.
    - dup2 + connect chain IS flagged (reverse shell pattern).

    Returns:
        {
            "processes": {pid: {...}},
            "parent_map": {child: parent},
            "events": [{"pid", "type", "target", "severity", "details"}],
            "flags": [unique suspicious flag strings],
            "network_destinations": [{"ip", "port", "category", "risk_score", "notes"}],
            "total_severity_score": float,
        }
    """
    processes: Dict[str, Dict[str, Any]] = {}
    parent_map: Dict[str, str] = {}
    syscalls_executed: List[Dict[str, Any]] = []
    suspicious_flags: List[str] = []
    network_destinations: List[Dict[str, Any]] = []
    total_severity: float = 0.0

    log_file = Path(log_path)
    if not log_file.exists():
        return {
            "processes": {},
            "parent_map": {},
            "events": [],
            "flags": [],
            "network_destinations": [],
            "total_severity_score": 0.0,
        }

    raw_lines = log_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    lines = _reassemble_lines(raw_lines)

    # Temporal tracking: convert timestamps to relative milliseconds from first event
    _first_timestamp_ms: float = 0.0
    _has_timestamps = False

    def _parse_timestamp(ts_str: str) -> float:
        """Convert HH:MM:SS.ffffff to milliseconds since epoch-like zero."""
        if not ts_str:
            return 0.0
        parts = ts_str.split(":")
        if len(parts) != 3:
            return 0.0
        h, m, s = int(parts[0]), int(parts[1]), float(parts[2])
        return (h * 3600 + m * 60 + s) * 1000.0  # ms

    # Track sequences for chain detection: (prev_type, prev_target) per pid
    pid_history: Dict[str, List[str]] = {}
    sequence_id = 0

    root_pid = None

    for line in lines:
        m = _LINE_RE.match(line)
        if not m:
            continue

        # Regex groups with timestamp: 1=bare_pid, 2=timestamp, 3=[pid], 4=syscall, 5=args
        ts_str = m.group(2)
        pid = m.group(3) or (m.group(1).strip() if m.group(1) else "0")
        if root_pid is None:
            root_pid = pid
        syscall = m.group(4)
        args_raw = m.group(5)

        # Parse timestamp
        absolute_ms = _parse_timestamp(ts_str)
        if absolute_ms > 0:
            _has_timestamps = True
            if _first_timestamp_ms == 0:
                _first_timestamp_ms = absolute_ms
        relative_ms = absolute_ms - _first_timestamp_ms if _has_timestamps and _first_timestamp_ms > 0 else 0.0

        # Initialize process record
        if pid not in processes:
            processes[pid] = {
                "pid": pid,
                "command": "unknown",
                "children": [],
                "network": [],
                "files": [],
                "syscall_counts": {},
            }
        proc = processes[pid]
        proc["syscall_counts"][syscall] = proc["syscall_counts"].get(syscall, 0) + 1

        # Is this an infrastructure process? We consider root_pid as infrastructure.
        is_root_wrapper = (pid == root_pid)

        # Severity base for this syscall type
        severity = SEVERITY_WEIGHTS.get(syscall, 0.0)
        prev_event_count = len(syscalls_executed)

        # Build common temporal fields for every event
        def _make_event(evt_type: str, target: str, sev: float, details: Dict[str, Any]) -> Dict[str, Any]:
            nonlocal sequence_id
            sequence_id += 1
            return {
                "pid": pid,
                "type": evt_type,
                "target": target,
                "severity": sev,
                "details": details,
                "timestamp": ts_str or "",
                "sequence_id": sequence_id,
                "relative_ms": round(relative_ms, 2),
            }

        # ------------------------------------------------------------------ #
        #  clone / fork / vfork — track parent-child
        # ------------------------------------------------------------------ #
        if syscall in ("clone", "fork", "vfork"):
            res_match = _RET_RE.search(args_raw)
            if res_match:
                child_pid = res_match.group(1)
                parent_map[child_pid] = pid
                proc["children"].append(child_pid)
            syscalls_executed.append(_make_event(
                syscall,
                f"child_pid={res_match.group(1) if res_match else '?'}",
                severity,
                {},
            ))

        # ------------------------------------------------------------------ #
        #  execve — what binary is being launched?
        # ------------------------------------------------------------------ #
        elif syscall == "execve":
            binary_match = re.match(r'"([^"]+)"', args_raw)
            if binary_match:
                target_bin = binary_match.group(1)
                proc["command"] = target_bin.split("/")[-1]

                # Check for failure (e.g. -1 ENOEXEC)
                retval = _extract_strace_retval(args_raw)
                is_failed = retval is not None and retval < 0
                argv_str = _extract_execve_argv(args_raw)

                is_benign = _is_benign_binary(target_bin) or is_failed

                if not is_benign:
                    severity = max(severity, 7.0)
                    suspicious_flags.append(
                        f"Process {pid} spawned unexpected binary: {target_bin}"
                    )
                else:
                    # Failed PATH-search execve (ENOENT) and known-benign binaries
                    # should not accumulate severity — each failed lookup was adding
                    # 1.0 to total_severity (20+ calls for lsb_release/uname alone),
                    # pushing benign scans past the 15.0 hard-block threshold.
                    severity = 0.0

                if is_root_wrapper and is_benign:
                    severity = 0.0

                exec_details: Dict[str, Any] = {
                    "benign": is_benign,
                    "failed": is_failed,
                }
                if retval is not None:
                    exec_details["retval"] = retval
                if argv_str:
                    exec_details["argv"] = argv_str

                syscalls_executed.append(_make_event(
                    "execve",
                    target_bin,
                    severity,
                    exec_details,
                ))

        # ------------------------------------------------------------------ #
        #  connect — where is it trying to reach?
        # ------------------------------------------------------------------ #
        elif syscall == "connect":
            ip_match = re.search(r'sin_addr=inet_addr\("([^"]+)"\)', args_raw)
            port_match = re.search(r'sin_port=htons\((0x[0-9a-fA-F]+|[0-9]+)\)', args_raw)
            if ip_match:
                ip = ip_match.group(1)
                port = port_match.group(1) if port_match else None
                target = f"{ip}:{port}" if port else ip

                classification = _classify_destination(ip, port)
                network_destinations.append(classification)
                proc["network"].append(target)

                severity = classification["risk_score"]
                if classification["category"] == "suspicious":
                    for note in classification["notes"]:
                        suspicious_flags.append(f"Network: {target} — {note}")

                syscalls_executed.append(_make_event(
                    "connect",
                    target,
                    severity,
                    classification,
                ))

        # ------------------------------------------------------------------ #
        #  openat / read / write / unlink — file access
        # ------------------------------------------------------------------ #
        elif syscall in ("openat", "read", "write", "unlink", "unlinkat", "chmod"):
            if syscall in ("read", "write"):
                # For read/write, arg 2 is a data buffer — NEVER a destination filename.
                # Only extract absolute paths from strace -yy fd annotations (e.g. 3</etc/foo>).
                fd_match = _FD_PATH_ANNOT_RE.match(args_raw)
                filepath = fd_match.group(1) if fd_match else None
            else:
                file_match = re.search(r',\s*"([^"]+)"', args_raw)
                filepath = file_match.group(1) if file_match else None
            if filepath:
                proc["files"].append(filepath)

                is_pip_internal = any(s in filepath for s in BENIGN_PATH_SUBSTRINGS)
                if _is_sensitive_path(filepath) and not _is_benign_path(filepath) and not is_pip_internal:
                    severity = max(severity, 8.0)
                    suspicious_flags.append(
                        f"Sensitive file access ({syscall}): {filepath}"
                    )

                file_details: Dict[str, Any] = {"sensitive": _is_sensitive_path(filepath)}
                if syscall == "openat":
                    flags_match = _OPENAT_FLAGS_RE.search(args_raw)
                    if flags_match:
                        file_details["flags"] = flags_match.group(1)
                retval = _extract_strace_retval(args_raw)
                if retval is not None:
                    file_details["retval"] = retval

                syscalls_executed.append(_make_event(
                    syscall,
                    filepath,
                    severity,
                    file_details,
                ))

        # ------------------------------------------------------------------ #
        #  mmap / mprotect — memory operations (code injection vector)
        # ------------------------------------------------------------------ #
        elif syscall in ("mmap", "mprotect"):
            # mprotect with PROT_EXEC on RW memory is a red flag
            has_prot_exec = "PROT_EXEC" in args_raw
            is_rwx = False
            if has_prot_exec:
                # DYNAMIC LINKER BASELINE: Do NOT flag mprotect on library memory regions as code injection
                # UNLESS it explicitly sets PROT_EXEC on a previously writable (PROT_WRITE) region.
                # Non-RWX mprotect (PROT_READ|PROT_EXEC) is the dynamic linker marking .text
                # segments executable — completely routine for every shared library load.
                # Adding severity 1.0 per call accumulated to 27.5+ on a benign pip install
                # (which loads libc, libm, libz, etc.) and falsely crossed the high-severity boost
                # threshold of 15.0, adding +30 to risk_score.
                if "PROT_WRITE" in args_raw:
                    is_rwx = True
                    severity = max(severity, 8.0)
                    if not is_root_wrapper:
                        suspicious_flags.append(
                            f"Suspicious memory protection (RWX) in PID {pid}"
                        )

            if not is_root_wrapper:
                syscalls_executed.append(_make_event(
                    syscall,
                    f"flags={args_raw.split(',')[0] if ',' in args_raw else args_raw[:80]}",
                    severity,
                    {"has_prot_exec": is_rwx},
                ))
            else:
                severity = 0.0

        # ------------------------------------------------------------------ #
        #  sendto / socket — raw socket creation
        #
        #  Only flag SOCK_RAW socket creation — normal TCP (SOCK_STREAM) and
        #  UDP (SOCK_DGRAM) sockets are routine pip/npm registry connections
        #  and were previously inflating total_severity with false +5.0 hits,
        #  driving spurious "high severity boost" verdicts.
        # ------------------------------------------------------------------ #
        elif syscall == "socket":
            if "AF_INET" in args_raw and "SOCK_RAW" in args_raw:
                proc["network"].append("AF_INET_RAWSOCKET")
                severity = max(severity, 5.0)
                suspicious_flags.append(
                    f"Raw socket (SOCK_RAW/AF_INET) created in PID {pid}"
                )
                syscalls_executed.append(_make_event(
                    syscall,
                    "SOCK_RAW",
                    severity,
                    {},
                ))
        elif syscall == "sendto":
            if "AF_INET" in args_raw:
                proc["network"].append("AF_INET_SENDTO")
                # sendto without prior connect can indicate exfil but is not
                # conclusive alone — use low severity 2.0, not 5.0, so that
                # routine pip PyPI traffic doesn't cross the high-severity threshold
                severity = max(severity, 2.0)
                syscalls_executed.append(_make_event(
                    syscall,
                    "AF_INET",
                    2.0,
                    {},
                ))

        # ------------------------------------------------------------------ #
        #  dup2 — reverse shell indicator (especially after connect)
        # ------------------------------------------------------------------ #
        elif syscall == "dup2":
            severity = max(severity, 6.0)
            # Check if there was a recent connect in this pid
            hist = pid_history.get(pid, [])
            if "connect" in hist:
                severity = 9.0
                suspicious_flags.append(
                    f"Reverse shell pattern: connect followed by dup2 in PID {pid}"
                )
            syscalls_executed.append(_make_event(
                "dup2",
                "fd_redirection",
                severity,
                {},
            ))

        # ------------------------------------------------------------------ #
        #  getaddrinfo — DNS resolution
        # ------------------------------------------------------------------ #
        elif syscall == "getaddrinfo":
            syscalls_executed.append(_make_event(
                "getaddrinfo",
                "dns_lookup",
                severity,
                {},
            ))

        # ------------------------------------------------------------------ #
        #  getuid / geteuid / getcwd — recon
        # ------------------------------------------------------------------ #
        elif syscall in ("getuid", "geteuid", "getcwd"):
            hist = pid_history.get(pid, [])
            # getuid right after a connect is suspicious (exfil user context)
            if "connect" in hist and syscall in ("getuid", "geteuid"):
                severity = max(severity, 4.0)
            syscalls_executed.append(_make_event(
                syscall,
                syscall,
                severity,
                {},
            ))

        # ------------------------------------------------------------------ #
        #  pipe / pipe2 — IPC (used in C2 channels)
        # ------------------------------------------------------------------ #
        elif syscall in ("pipe", "pipe2"):
            syscalls_executed.append(_make_event(
                syscall,
                "pipe",
                severity,
                {},
            ))

        # ------------------------------------------------------------------ #
        #  Phase 1: Additional critical syscalls (ptrace, memfd_create, prctl, seccomp, ioctl, bpf)
        # ------------------------------------------------------------------ #
        elif syscall == "ptrace":
            # ptrace is a code injection detection technique - very suspicious
            severity = max(severity, 9.0)
            suspicious_flags.append(f"ptrace detected in PID {pid} — possible code injection")
            syscalls_executed.append(_make_event(
                syscall,
                "ptrace",
                severity,
                {},
            ))

        elif syscall == "memfd_create":
            # memfd_create creates in-memory executables - common malware evasion
            severity = max(severity, 9.0)
            suspicious_flags.append(f"memfd_create detected in PID {pid} — possible in-memory executable")
            syscalls_executed.append(_make_event(
                syscall,
                "memfd",
                severity,
                {},
            ))

        elif syscall == "prctl":
            # prctl can be used for process hiding, persistence, sleep control
            severity = max(severity, 6.0)
            suspicious_flags.append(f"prctl detected in PID {pid} — possible process control")
            syscalls_executed.append(_make_event(
                syscall,
                "prctl",
                severity,
                {},
            ))

        elif syscall == "seccomp":
            # seccomp is syscall filtering - sandbox evasion
            severity = max(severity, 8.0)
            suspicious_flags.append(f"seccomp detected in PID {pid} — possible sandbox evasion")
            syscalls_executed.append(_make_event(
                syscall,
                "seccomp",
                severity,
                {},
            ))

        elif syscall in ("init_module", "finit_module"):
            # Kernel module loading - extremely suspicious
            severity = max(severity, 10.0)
            suspicious_flags.append(f"Kernel module loading ({syscall}) detected in PID {pid}")
            syscalls_executed.append(_make_event(
                syscall,
                "kernel_module",
                severity,
                {},
            ))

        elif syscall == "bpf":
            # eBPF injection
            severity = max(severity, 9.0)
            suspicious_flags.append(f"bpf syscall detected in PID {pid} — possible eBPF injection")
            syscalls_executed.append(_make_event(
                syscall,
                "bpf",
                severity,
                {},
            ))

        elif syscall == "ioctl":
            # Device manipulation, TTY tricks
            severity = max(severity, 3.0)
            syscalls_executed.append(_make_event(
                syscall,
                "ioctl",
                severity,
                {},
            ))

        # ------------------------------------------------------------------ #
        #  Any other syscall — track it but don't flag
        # ------------------------------------------------------------------ #
        else:
            if not is_root_wrapper:
                syscalls_executed.append(_make_event(
                    syscall,
                    "other",
                    0.0,
                    {},
                ))

        # Keep security-relevant syscalls even on root_pid (single-process scripts,
        # persistence writes, credential reads, and outbound connects can run directly
        # in the first PID). Only suppress noisy housekeeping syscalls for root_pid.
        if is_root_wrapper and syscall not in (
            "execve", "connect", "openat", "openat2", "write",
            "unlink", "unlinkat", "chmod", "mmap", "mprotect",
            "clone", "fork", "vfork",
        ):
            # Already handled some above, for others we just pop the last appended event if it was appended
            # Actually, to be safer, we can just intercept them in each branch.
            # But the simplest is to only add severity if not root_wrapper.
            severity = 0.0
            # Remove only if *this* syscall appended an event (never pop a prior event)
            if len(syscalls_executed) > prev_event_count:
                syscalls_executed.pop()

        # Update total severity
        total_severity += severity

        # Track per-pid syscall history for chain detection
        if pid not in pid_history:
            pid_history[pid] = []
        pid_history[pid].append(syscall)

    # Detect credential theft chains: clone → execve → openat /etc/shadow
    for evt_list in [syscalls_executed]:
        for i in range(len(evt_list) - 2):
            e0, e1, e2 = evt_list[i], evt_list[i + 1], evt_list[i + 2]
            if (
                e0["type"] in ("clone", "fork", "vfork")
                and e1["type"] == "execve"
                and e2["type"] == "openat"
                and _is_sensitive_path(e2["target"])
            ):
                suspicious_flags.append(
                    f"Credential theft chain detected: "
                    f"PID {e0['pid']} clone→execve→openat {e2['target']}"
                )
                total_severity += 10.0

    return {
        "processes": processes,
        "parent_map": parent_map,
        "events": syscalls_executed,
        "flags": list(set(suspicious_flags)),
        "network_destinations": network_destinations,
        "total_severity_score": round(total_severity, 2),
        "has_timestamps": _has_timestamps,
        "event_count": len(syscalls_executed),
    }
