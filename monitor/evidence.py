"""
SPDX-License-Identifier: Apache-2.0
Copyright (C) 2026 TraceTree Authors

Hard-evidence layer as a pure function.
Evaluates deterministic security invariants over parsed telemetry data.
Uses event fields only, never comm or process names.
"""

import ipaddress
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple


@dataclass
class EvidenceItem:
    """An item of hard evidence citing specific event sequence IDs."""
    id: str
    rule: str
    sequence_ids: List[int]
    details: Dict[str, Any] = field(default_factory=dict)

    def __getitem__(self, key: str) -> Any:
        if hasattr(self, key):
            return getattr(self, key)
        return self.details[key]

    def get(self, key: str, default: Any = None) -> Any:
        if hasattr(self, key):
            return getattr(self, key)
        return self.details.get(key, default)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "rule": self.rule,
            "sequence_ids": self.sequence_ids,
            "details": self.details,
        }


# Prefix paths considered writable / user-controlled for execution
WRITABLE_EXEC_PREFIXES = (
    "/tmp/",
    "/dev/shm/",
    "/var/tmp/",
    "/home/",
    "/root/",
    "/Users/",
)

WRITABLE_EXEC_EXACT = frozenset([
    "/tmp",
    "/dev/shm",
    "/var/tmp",
    "/home",
    "/root",
    "/Users",
])

# Sensitive credential file patterns (excluding /etc/passwd)
CREDENTIAL_EXACT_PATHS = frozenset([
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
])

CREDENTIAL_PATH_PREFIXES = (
    "/etc/sudoers.d/",
)

SSH_PRIVATE_KEY_NAMES = frozenset([
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "identity",
])

# Cloud / token credential indicators
CREDENTIAL_FILENAME_PATTERNS = [
    re.compile(r"^\.env(\..+)?$"),
    re.compile(r"^credentials(\.db|\.json|\.ini)?$"),
    re.compile(r"^application_default_credentials\.json$"),
]

# Write persistence paths
PERSISTENCE_PREFIXES = (
    "/etc/cron",
    "/var/spool/cron",
    "/etc/systemd/system",
    "/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/etc/profile",
)

PERSISTENCE_EXACT = frozenset([
    "/etc/crontab",
    "/etc/bash.bashrc",
])

PERSISTENCE_BASENAMES = (
    "authorized_keys",
    "authorized_keys2",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".profile",
)

# Open write flag masks (Linux)
O_ACCMODE = 3
O_RDONLY = 0
O_WRONLY = 1
O_RDWR = 2
O_CREAT = 64
O_EXCL = 128
O_TRUNC = 512
O_APPEND = 1024
WRITE_FLAGS_MASK = O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND


def _is_write_intent(event: Dict[str, Any]) -> bool:
    """Determine whether an open/write event expresses intent to write/modify a file."""
    evt_type = event.get("type", "")
    if evt_type in ("write", "writev", "pwrite64", "pwritev", "pwritev2"):
        return True

    if evt_type in ("open", "openat", "openat2"):
        details = event.get("details", {})
        flags_val = details.get("flags")
        if isinstance(flags_val, int):
            if (flags_val & O_ACCMODE) in (O_WRONLY, O_RDWR):
                return True
            if (flags_val & (O_CREAT | O_TRUNC | O_APPEND)) != 0:
                return True
        elif isinstance(flags_val, str):
            for wflag in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"):
                if wflag in flags_val:
                    return True
        elif isinstance(flags_val, list):
            for item in flags_val:
                if item in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"):
                    return True

        flags_raw = details.get("flags_raw")
        if isinstance(flags_raw, int):
            if (flags_raw & O_ACCMODE) in (O_WRONLY, O_RDWR):
                return True
            if (flags_raw & (O_CREAT | O_TRUNC | O_APPEND)) != 0:
                return True

        mode_val = details.get("mode")
        if isinstance(mode_val, str) and any(m in mode_val for m in ("w", "a", "+")):
            return True

    return False


def _is_write_only_create(event: Dict[str, Any]) -> bool:
    """
    Return True only when open proves successful exclusive creation of a new file:
    O_WRONLY|O_CREAT|O_EXCL (never O_RDONLY/O_RDWR) and retval >= 0.
    """
    details = event.get("details", {})
    retval = event.get("retval")
    if retval is None:
        retval = details.get("retval")
    if not isinstance(retval, int) or isinstance(retval, bool) or retval < 0:
        return False

    flags_val = details.get("flags")
    if isinstance(flags_val, int):
        return (
            (flags_val & O_ACCMODE) == O_WRONLY
            and (flags_val & O_CREAT) != 0
            and (flags_val & O_EXCL) != 0
        )
    if isinstance(flags_val, str):
        tokens = {tok.strip() for tok in flags_val.replace("|", ",").split(",") if tok.strip()}
        return {"O_WRONLY", "O_CREAT", "O_EXCL"}.issubset(tokens) and "O_RDWR" not in tokens
    if isinstance(flags_val, list):
        flag_set = set(flags_val)
        return {"O_WRONLY", "O_CREAT", "O_EXCL"}.issubset(flag_set) and "O_RDWR" not in flag_set
    return False


def _is_temp_non_system_credential_path(norm_path: str) -> bool:
    """
    True only for basename-matched credential names under /tmp/ (e.g. unpacked
    package test fixtures), excluding system and home/cloud credential dirs.
    """
    if not norm_path.startswith("/tmp/"):
        return False
    if norm_path in CREDENTIAL_EXACT_PATHS:
        return False
    if any(norm_path.startswith(prefix) for prefix in CREDENTIAL_PATH_PREFIXES):
        return False
    if any(seg in norm_path for seg in ("/.ssh/", "/.aws/", "/.kube/", "/.azure/", "/.gcloud/", "/gcloud/")):
        return False
    return True


def _get_target_path(event: Dict[str, Any]) -> str:
    """Extract clean target path from event."""
    target = event.get("target") or ""
    details = event.get("details", {})
    path = details.get("path") or details.get("filename") or details.get("raw_path") or target
    if path.startswith("relative to cwd: "):
        path = path[len("relative to cwd: "):]
    elif path.startswith("relative to fd "):
        # e.g., "relative to fd 3: foo"
        parts = path.split(": ", 1)
        if len(parts) == 2:
            path = parts[1]
    return path.strip()


def _is_writable_path(path: str) -> bool:
    """Check if execution path is under writable directories."""
    if not path:
        return False
    norm = os.path.normpath(path)
    if norm in WRITABLE_EXEC_EXACT:
        return True
    for prefix in WRITABLE_EXEC_PREFIXES:
        if norm.startswith(prefix):
            return True
    return False


def _is_credential_path(path: str) -> bool:
    """Check if path is a credential file (strictly excluding /etc/passwd)."""
    if not path:
        return False
    norm = os.path.normpath(path)
    if norm == "/etc/passwd":
        return False

    if norm in CREDENTIAL_EXACT_PATHS:
        return True

    for prefix in CREDENTIAL_PATH_PREFIXES:
        if norm.startswith(prefix):
            return True

    basename = os.path.basename(norm)

    # SSH private keys
    if basename in SSH_PRIVATE_KEY_NAMES:
        return True
    if "/.ssh/" in norm:
        if basename.startswith("id_") and not basename.endswith(".pub"):
            return True

    # Cloud credential files (.aws/credentials, .kube/config, etc.)
    if "/.aws/" in norm and basename in ("credentials", "config"):
        return True
    if "/.kube/" in norm and basename == "config":
        return True
    if "/.azure/" in norm:
        return True
    if "/.gcloud/" in norm or "/gcloud/" in norm:
        if "credentials" in basename:
            return True

    for pat in CREDENTIAL_FILENAME_PATTERNS:
        if pat.match(basename):
            return True

    return False


def _is_persistence_write(path: str) -> bool:
    """Check if write targets persistence mechanisms."""
    if not path:
        return False
    norm = os.path.normpath(path)

    if norm in PERSISTENCE_EXACT:
        return True

    for prefix in PERSISTENCE_PREFIXES:
        if norm.startswith(prefix):
            return True

    basename = os.path.basename(norm)
    for b in PERSISTENCE_BASENAMES:
        if basename == b:
            return True

    return False


def _extract_ip(destination: str) -> Optional[str]:
    """Extract IP string from host:port or [ipv6]:port destination."""
    if not destination or destination == "unix_socket":
        return None
    dest = destination.strip()
    if dest.startswith("[") and "]" in dest:
        # IPv6 [addr]:port
        return dest[1:dest.index("]")]
    if ":" in dest:
        parts = dest.rsplit(":", 1)
        return parts[0]
    return dest


def _is_public_or_metadata(event: Dict[str, Any]) -> Tuple[bool, str]:
    """
    Check if a connect event targets public, link-local, or cloud metadata.
    Returns (matches, reason).
    """
    details = event.get("details", {})
    if details.get("category") == "unix" or details.get("family") == 1:
        return False, "unix_socket"

    if details.get("is_cloud_metadata"):
        return True, "cloud_metadata"

    target = event.get("target") or details.get("destination") or ""
    if not target or target == "unix_socket":
        return False, "empty_or_unix"

    ip_str = _extract_ip(target)
    if not ip_str:
        return False, "no_ip"

    if ip_str == "169.254.169.254" or "169.254.169.254" in target:
        return True, "cloud_metadata"

    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False, "unparseable_ip"

    if ip.is_loopback:
        return False, "loopback"

    if ip.is_link_local:
        return True, "link_local"

    if ip.is_private:
        return False, "private"

    if ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return False, "reserved_or_multicast"

    # Globally routable public IP
    return True, "public_internet"


def extract_hard_evidence(parsed_data: Dict[str, Any]) -> List[EvidenceItem]:
    """
    Pure function to evaluate deterministic hard evidence rules over parsed data.
    Does not inspect process names, comm, or severity thresholds.
    """
    events = parsed_data.get("events", [])
    evidence_items: List[EvidenceItem] = []
    item_counter = 0

    # Track paths written during this execution: normalized_path -> list of sequence_ids
    written_paths: Dict[str, List[int]] = {}
    # Track /tmp basename-matched credential files created by this run (O_WRONLY|O_CREAT)
    # so unpacking a package's own tests/.env or example id_ecdsa does not false-positive.
    created_temp_creds: Set[str] = set()

    for evt in events:
        seq_id = evt.get("sequence_id")
        seq_ids = [seq_id] if seq_id is not None else []
        evt_type = evt.get("type", "")
        details = evt.get("details", {})

        # Rule 5: writes to cron, systemd units, shell rc files or authorized_keys
        # Track writes and check persistence targets
        if _is_write_intent(evt):
            target_path = _get_target_path(evt)
            if target_path:
                norm_p = os.path.normpath(target_path)
                written_paths.setdefault(norm_p, []).append(seq_id)

                if _is_persistence_write(norm_p):
                    item_counter += 1
                    evidence_items.append(
                        EvidenceItem(
                            id=f"ev-{item_counter}",
                            rule="write_persistence",
                            sequence_ids=seq_ids,
                            details={"path": norm_p, "event_type": evt_type},
                        )
                    )

        # Rule 1, 2, 7, 8: EXEC checks
        if evt_type == "execve":
            # Failed or superseded exec attempts must not count
            retval = details.get("retval")
            if retval is not None and retval < 0:
                continue

            is_unreadable = bool(details.get("execve_filename_unreadable"))
            target_path = _get_target_path(evt)
            target_from_argv = False

            argv_str = details.get("argv", "")
            argv_tokens = argv_str.split() if argv_str else []

            # 1. When execve_filename_unreadable is set, use the first token of argv as exec target
            if is_unreadable or not target_path:
                if argv_tokens:
                    target_path = argv_tokens[0]
                    target_from_argv = True

            if target_path:
                norm_exec = os.path.normpath(target_path)

                # Rule 1: exec of a path under /tmp, /dev/shm, /var/tmp or a home directory
                if _is_writable_path(norm_exec):
                    item_counter += 1
                    ev_details: Dict[str, Any] = {"path": norm_exec}
                    if target_from_argv:
                        ev_details["target_from_argv"] = True
                    evidence_items.append(
                        EvidenceItem(
                            id=f"ev-{item_counter}",
                            rule="exec_writable_path",
                            sequence_ids=seq_ids,
                            details=ev_details,
                        )
                    )

                # Rule 2: exec of a path the run itself wrote earlier
                if norm_exec in written_paths:
                    prior_seqs = [s for s in written_paths[norm_exec] if s is not None and (seq_id is None or s < seq_id)]
                    if prior_seqs:
                        item_counter += 1
                        ev_details = {"path": norm_exec, "write_sequence_ids": prior_seqs}
                        if target_from_argv:
                            ev_details["target_from_argv"] = True
                        evidence_items.append(
                            EvidenceItem(
                                id=f"ev-{item_counter}",
                                rule="exec_self_written_path",
                                sequence_ids=prior_seqs + seq_ids,
                                details=ev_details,
                            )
                        )

            # 2. Rule 7: unreadable_exec_after_writable_write
            # An exec with unreadable filename, preceded in the same run by a write to a writable path
            # whose normalized path equals argv[0] or any argv token, is hard evidence citing the write
            # and exec sequence IDs. An unreadable exec with no matching write must NOT be evidence.
            if is_unreadable and argv_tokens:
                matched_writes: List[int] = []
                matched_paths: List[str] = []
                for tok in argv_tokens:
                    norm_tok = os.path.normpath(tok)
                    if norm_tok in written_paths and _is_writable_path(norm_tok):
                        prior_seqs = [s for s in written_paths[norm_tok] if s is not None and (seq_id is None or s < seq_id)]
                        if prior_seqs:
                            matched_writes.extend(prior_seqs)
                            matched_paths.append(norm_tok)

                if matched_writes:
                    item_counter += 1
                    unique_writes = sorted(list(set(matched_writes)))
                    evidence_items.append(
                        EvidenceItem(
                            id=f"ev-{item_counter}",
                            rule="unreadable_exec_after_writable_write",
                            sequence_ids=unique_writes + seq_ids,
                            details={
                                "path": matched_paths[0],
                                "matched_paths": matched_paths,
                                "write_sequence_ids": unique_writes,
                                "argv": argv_str,
                            },
                        )
                    )

        # Revoke temp credential exemption if the path is unlinked or renamed
        elif evt_type in ("unlink", "unlinkat", "rename", "renameat", "renameat2"):
            rm_path = _get_target_path(evt)
            if rm_path:
                created_temp_creds.discard(os.path.normpath(rm_path))

        # Rule 3: open of /etc/shadow, /etc/sudoers, ssh private keys, cloud credential files
        elif evt_type in ("open", "openat", "openat2"):
            target_path = _get_target_path(evt)
            if _is_credential_path(target_path):
                norm_cred = os.path.normpath(target_path)
                if _is_temp_non_system_credential_path(norm_cred):
                    if _is_write_only_create(evt):
                        created_temp_creds.add(norm_cred)
                        continue
                    if norm_cred in created_temp_creds:
                        continue
                item_counter += 1
                evidence_items.append(
                    EvidenceItem(
                        id=f"ev-{item_counter}",
                        rule="open_credentials",
                        sequence_ids=seq_ids,
                        details={"path": norm_cred},
                    )
                )

        # Rule 4: connect to a public, link-local or metadata address
        elif evt_type == "connect":
            matches, reason = _is_public_or_metadata(evt)
            if matches:
                item_counter += 1
                evidence_items.append(
                    EvidenceItem(
                        id=f"ev-{item_counter}",
                        rule="connect_public_or_metadata",
                        sequence_ids=seq_ids,
                        details={
                            "destination": evt.get("target") or details.get("destination"),
                            "reason": reason,
                        },
                    )
                )

        # Rule 6: ptrace
        elif evt_type == "ptrace":
            item_counter += 1
            evidence_items.append(
                EvidenceItem(
                    id=f"ev-{item_counter}",
                    rule="ptrace",
                    sequence_ids=seq_ids,
                    details={
                        "target_pid": details.get("target_pid"),
                        "request": details.get("request"),
                    },
                )
            )

    return evidence_items
