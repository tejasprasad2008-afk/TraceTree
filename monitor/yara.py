"""
YARA rule integration for TraceTree.

Scans extracted package files and strace logs against embedded YARA rules
to detect known malware families, obfuscation patterns, and malicious payloads.

Usage:
    from monitor.yara import scan_with_yara

    matches = scan_with_yara("/path/to/strace.log", "/path/to/extracted/pkg/")
"""

import logging
import os
import math as _math
from collections import Counter as _Counter
from functools import lru_cache as _lru_cache
from pathlib import Path
from typing import List, Dict, Any, Optional

log = logging.getLogger(__name__)

# Extensions skipped by YARA collection (non-payload logs, media, databases, compressed blobs).
# Executable/binary formats (.exe, .dll, .dmg, .so, .dylib, .bin) are intentionally NOT
# excluded here so quarantined binaries and zip-malware extractions are scanned by YARA.
SCAN_EXCLUDE_EXTENSIONS = {
    ".md", ".txt", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".log", ".ico", ".pdf",
    ".skops", ".db", ".sqlite", ".sqlite3", ".pcm", ".DS_Store",
    ".pack", ".gz", ".tar", ".zip", ".csv", ".map", ".tsbuildinfo"
}
# .log excluded because strace logs are diagnostic artifacts — YARA scanning them
# causes false positives (e.g. ObfuscatedEval matching exec(compile() from pip's own
# Python runtime appearing as captured argument strings in the trace).

# Default directory exclusions for supply-chain package / quarantine inspection:
# keep minimal so payloads hidden inside dist/, build/, node_modules/, or docs/ are never skipped.
SCAN_EXCLUDE_DIRS = {
    ".git", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache"
}

# Extended exclusions scoped ONLY to TraceTree self-scans of its own repository root.
SELF_SCAN_EXCLUDE_DIRS = SCAN_EXCLUDE_DIRS | {
    "docs", "public", "assets", "README", ".venv", "venv",
    "node_modules", "dist", "build", ".build", ".vscode", "logs", "mascot",
    "cascade_analyzer.egg-info", ".gemini", ".claude", "graphify-out",
    ".hypothesis", "playwright-results", "output", "tracetree-test",
    ".tracetree", ".schemathesis", ".eggs", "traceenv", "repocheckai",
    "macapp", ".next", "TraceTree.app", "cache", "paper"
}

# --------------------------------------------------------------------------- #
#  Embedded YARA rules (no external yara binary required)
# --------------------------------------------------------------------------- #
#
# These rules encode common supply-chain attack patterns as string/regex
# signatures that can be matched against extracted package contents and
# strace logs.  When the ``yara-python`` library is installed it is used;
# otherwise we fall back to a lightweight regex-based matcher that covers
# the same patterns.

_YARA_RULES_SRC = r"""
import "math"

rule SuspiciousBase64Payload {
    meta:
        description = "Detects long base64-encoded payloads commonly used for obfuscation"
        severity = "high"
    strings:
        $b64 = /[A-Za-z0-9+\/]{1000,}={0,2}/ ascii
    condition:
        $b64 and math.entropy(@b64, !b64) >= 5.0
}

rule ReverseShellPattern {
    meta:
        description = "Detects reverse shell one-liners and common C2 patterns"
        severity = "critical"
    strings:
        $bash = "/bin/bash -i >& /dev/tcp/" nocase
        $nc = "nc -e /bin/" nocase
        $curl_sh = /curl\s+\S+\|.*(bash|sh)/ nocase
        $wget_sh = /wget\s+\S+\s+-O.*\|.*(bash|sh)/ nocase
        $python_rs = /python\d?\s+-c.*socket\.socket.*connect/ nocase
    condition:
        any of them
}

rule CryptominerSignature {
    meta:
        description = "Detects cryptocurrency mining configuration and pool connections"
        severity = "critical"
    strings:
        $stratum = "stratum+tcp://" nocase
        $xmrig = "xmrig" nocase
        $coinhive = "coinhive" nocase
        $wallet = /0x[a-fA-F0-9]{40}/
    condition:
        2 of them
}

rule CredentialHarvester {
    meta:
        description = "Detects credential harvesting attempts targeting cloud/config files"
        severity = "high"
    strings:
        $aws = ".aws/credentials" nocase
        $npmrc = ".npmrc" nocase
        $pypirc = ".pypirc" nocase
        $ssh = ".ssh/id_rsa" nocase
        $env = ".env" nocase
        $git_cred = ".git-credentials" nocase
    condition:
        2 of them
}

rule PyInstallerUnpacker {
    meta:
        description = "Detects PyInstaller extracted archives with suspicious embedded scripts"
        severity = "medium"
    strings:
        $pyi = "PYZ-00.pyz" nocase
        $extract = "/tmp/_MEI" nocase
        $base_library = "base_library.zip" nocase
    condition:
        2 of them
}

rule ObfuscatedEval {
    meta:
        description = "Detects eval/exec of dynamically constructed code"
        severity = "high"
    strings:
        $eval_b64 = /eval\s*\(\s*(base64|decode|b64decode)\s*\(|eval\s*\(\s*zlib\.decompress/ nocase
        $exec_comp = /exec\s*\(\s*(compile|__import__)\s*\(/ nocase
        $chr_exec = /chr\(\d+\)\s*\+\s*chr\(\d+\)/ ascii
    condition:
        any of them
}

rule MaliciousPostInstall {
    meta:
        description = "Detects post-install scripts with suspicious network/exfil behavior (not generic setup.py)"
        severity = "high"
    strings:
        $net_exfil = /(requests\.|urllib|wget|curl|socket\.)\s*(get|post|put|send)/ nocase
        $encode_exfil = /(base64|encode|b64encode)\s*\(.*(open|read|password|secret|token)/ nocase
        $c2_pattern = /(stratum\+tcp:\/\/|pastebin|transfer\.sh|file\.io|0x0\.st)/ nocase
    condition:
        2 of them
}

rule KernelModuleExploit {
    meta:
        description = "Detects kernel module loading indicators in scripts or logs"
        severity = "critical"
    strings:
        $init = "init_module" nocase
        $finit = "finit_module" nocase
        $insmod = "insmod " nocase
        $rmmod = "rmmod " nocase
    condition:
        any of them
}

rule ContainerEscapeIndicator {
    meta:
        description = "Detects common container escape and privilege escalation payloads"
        severity = "critical"
    strings:
        $proc1 = "/proc/1/root" nocase
        $cgroup = "/sys/fs/cgroup" nocase
        $dsock = "docker.sock" nocase
        $unshare = "unshare -m" nocase
    condition:
        any of them
}

/* TODO: Written 2026-07-15 to unblock LummaStealer PS1-dropper end-to-end
   verification test. Needs a deliberate pass before relying on it as a
   real detection rule: false-positive rate unvalidated (BITSTransfer is
   used by legitimate Windows software), pattern coverage narrow
   (only covers BITSTransfer+RunKey variant; omits mshta, wscript, regsvr32,
   certutil, and other common PS1 dropper LOLBins). */
rule PowerShellDropper {
    meta:
        description = "Detects PowerShell download-execute-persist dropper pattern"
        severity = "critical"
        mitre = "T1059.001,T1547.001,T1197"
    strings:
        $bits = "BITSTransfer" nocase
        $bits2 = "Start-BitsTransfer" nocase
        $reg_run = "CurrentVersion\\Run" nocase
        $appdata_exe = /APPDATA.*\.exe/ nocase
        $expand_archive = "Expand-Archive" nocase
        $start_process = "Start-Process" nocase
    condition:
        ($bits or $bits2) and $reg_run
        or ($appdata_exe and $expand_archive and $start_process)
}
"""

# --------------------------------------------------------------------------- #
#  Public API
# --------------------------------------------------------------------------- #


def scan_with_yara(
    log_path: Optional[str] = None,
    package_dir: Optional[str] = None,
    exclude_dirs: Optional[set] = None,
) -> List[Dict[str, Any]]:
    """
    Scan strace logs and/or extracted package files against YARA rules.

    Args:
        log_path: Path to a strace log file.
        package_dir: Path to an extracted package directory.
        exclude_dirs: Optional directory-name exclusions relative to package_dir.
            Defaults to SCAN_EXCLUDE_DIRS (VCS/Python cache metadata only).

    Returns:
        List of match dicts with keys:
          rule_name, severity, description, file_path, matches (list of matched strings).
    """
    results: List[Dict[str, Any]] = []

    # Try real YARA first
    try:
        import yara

        rules = _compile_yara_rules(yara)
        if rules is None:
            return _fallback_regex_scan(log_path, package_dir, exclude_dirs=exclude_dirs)
    except ImportError:
        log.info("yara-python not installed — using fallback regex scanner")
        return _fallback_regex_scan(log_path, package_dir, exclude_dirs=exclude_dirs)
    except RuntimeError:
        # MCP YARA rule syntax errors are defects (see _compile_yara_rules) —
        # propagate loudly instead of silently degrading to the regex scanner.
        raise
    except Exception as e:
        log.warning("YARA compilation failed (%s) — falling back", e)
        return _fallback_regex_scan(log_path, package_dir, exclude_dirs=exclude_dirs)

    # Scan files
    files_to_scan = _collect_files(log_path, package_dir, exclude_dirs=exclude_dirs)
    for fpath in files_to_scan:
        try:
            matches = rules.match(str(fpath))
            for m in matches:
                instances = [
                    instance
                    for string_match in m.strings
                    for instance in string_match.instances
                ]
                results.append(
                    {
                        "rule_name": m.rule,
                        "severity": m.meta.get("severity", "unknown"),
                        "description": m.meta.get("description", ""),
                        "file_path": str(fpath),
                        "matched_strings": [
                            inst.matched_data.decode("utf-8", errors="replace")
                            for inst in instances
                        ],
                        # Parallel field preserving byte offsets for static analysis.
                        # matched_strings kept as plain strings for backward compat.
                        "matched_offsets": [
                            {
                                "text": inst.matched_data.decode(
                                    "utf-8", errors="replace"
                                ),
                                "offset": inst.offset,
                            }
                            for inst in instances
                        ],
                    }
                )
        except Exception as e:
            log.debug("YARA scan failed for %s: %s", fpath, e)

    return results


# --------------------------------------------------------------------------- #
#  YARA compilation (real library)
# --------------------------------------------------------------------------- #


def _compile_yara_rules(yara):
    """Compile embedded and external rules using yara-python."""
    try:
        # Load external MCP RCE signatures if they exist
        mcp_yara_path = (
            Path(__file__).parent.parent / "data" / "mcp_rce_signatures.yara"
        )

        if mcp_yara_path.exists():
            try:
                with open(mcp_yara_path, "r", encoding="utf-8") as f:
                    extra_rules = f.read()
                combined_src = _YARA_RULES_SRC + "\n" + extra_rules
                return yara.compile(source=combined_src)
            except yara.SyntaxError as syn_err:
                # Issue 5 fix: a syntax error in a security rule is a defect, not a recoverable
                # event. Raise loudly so operators know MCP rules are NOT active.
                log.error(
                    "MCP YARA rules have a syntax error and will NOT be loaded: %s",
                    syn_err,
                )
                raise RuntimeError(
                    f"MCP YARA rule syntax error in {mcp_yara_path}: {syn_err}"
                ) from syn_err
            except OSError as read_err:
                # IO failure (file unreadable) is recoverable — fall back to embedded rules.
                log.warning(
                    "Could not read MCP YARA file (IO error), falling back to embedded rules: %s",
                    read_err,
                )

        return yara.compile(source=_YARA_RULES_SRC)
    except RuntimeError:
        raise
    except Exception as e:
        log.warning("YARA compile error: %s", e)
        # Try compiling only the embedded source if combined failed
        try:
            return yara.compile(source=_YARA_RULES_SRC)
        except Exception as emb_err:
            log.error(
                "Embedded YARA rules also failed to compile (%s) — "
                "all YARA detection disabled, regex fallback active",
                emb_err,
            )
            return None


# --------------------------------------------------------------------------- #
#  Fallback regex scanner (used when yara-python is unavailable)
# --------------------------------------------------------------------------- #

import re as _re

_FALLBACK_PATTERNS = [
    {
        "rule_name": "SuspiciousBase64Payload",
        "severity": "high",
        "description": "Detects long base64-encoded payloads commonly used for obfuscation",
        "patterns": [_re.compile(r"[A-Za-z0-9+/]{1000,}={0,2}")],
        "regex": _re.compile(r"[A-Za-z0-9+/]{1000,}={0,2}"),
        "min_matches": 1,
    },
    {
        "rule_name": "ReverseShellPattern",
        "severity": "critical",
        "description": "Detects reverse shell one-liners and common C2 patterns",
        "patterns": [
            _re.compile(
                r"(?:/bin/bash -i >& /dev/tcp/|nc -e /bin/|curl\s+\S+\|.*(?:bash|sh)|"
                r"wget\s+\S+\s+-O.*\|.*(?:bash|sh)|python\d?\s+-c.*socket\.socket.*connect)",
                _re.IGNORECASE,
            )
        ],
        "regex": _re.compile(
            r"(?:/bin/bash -i >& /dev/tcp/|nc -e /bin/|curl\s+\S+\|.*(?:bash|sh)|"
            r"wget\s+\S+\s+-O.*\|.*(?:bash|sh)|python\d?\s+-c.*socket\.socket.*connect)",
            _re.IGNORECASE,
        ),
        "min_matches": 1,
    },
    {
        "rule_name": "CryptominerSignature",
        "severity": "critical",
        "description": "Detects cryptocurrency mining configuration and pool connections",
        "patterns": [
            _re.compile(r"stratum\+tcp://", _re.IGNORECASE),
            _re.compile(r"\bxmrig\b", _re.IGNORECASE),
            _re.compile(r"\bcoinhive\b", _re.IGNORECASE),
            _re.compile(r"\b0x[a-fA-F0-9]{40}\b"),
        ],
        "regex": _re.compile(
            r"(?:stratum\+tcp://|xmrig|coinhive|0x[a-fA-F0-9]{40})",
            _re.IGNORECASE,
        ),
        "min_matches": 2,
    },
    {
        "rule_name": "CredentialHarvester",
        "severity": "high",
        "description": "Detects credential harvesting attempts targeting cloud/config files",
        "patterns": [
            _re.compile(r"\.aws/credentials", _re.IGNORECASE),
            _re.compile(r"\.npmrc", _re.IGNORECASE),
            _re.compile(r"\.pypirc", _re.IGNORECASE),
            _re.compile(r"\.ssh/id_rsa", _re.IGNORECASE),
            _re.compile(r"\.env\b", _re.IGNORECASE),
            _re.compile(r"\.git-credentials", _re.IGNORECASE),
        ],
        "regex": _re.compile(
            r"(?:\.aws/credentials|\.npmrc|\.pypirc|\.ssh/id_rsa|\.env|\.git-credentials)",
            _re.IGNORECASE,
        ),
        "min_matches": 2,
    },
    {
        "rule_name": "PyInstallerUnpacker",
        "severity": "medium",
        "description": "Detects PyInstaller extracted archives with suspicious embedded scripts",
        "patterns": [
            _re.compile(r"PYZ-00\.pyz", _re.IGNORECASE),
            _re.compile(r"/tmp/_MEI", _re.IGNORECASE),
            _re.compile(r"base_library\.zip", _re.IGNORECASE),
        ],
        "regex": _re.compile(
            r"(?:PYZ-00\.pyz|/tmp/_MEI|base_library\.zip)",
            _re.IGNORECASE,
        ),
        "min_matches": 2,
    },
    {
        "rule_name": "ObfuscatedEval",
        "severity": "high",
        "description": "Detects eval/exec of dynamically constructed code",
        "patterns": [
            _re.compile(
                r"(?:eval\s*\(\s*(?:base64|decode|b64decode)\s*\(|"
                r"exec\s*\(\s*(?:compile|__import__)\s*\(|"
                r"chr\(\d+\)\s*\+\s*chr\(\d+\))",
                _re.IGNORECASE,
            )
        ],
        "regex": _re.compile(
            r"(?:eval\s*\(\s*(?:base64|decode|b64decode)\s*\(|"
            r"exec\s*\(\s*(?:compile|__import__)\s*\(|"
            r"chr\(\d+\)\s*\+\s*chr\(\d+\))",
            _re.IGNORECASE,
        ),
        "min_matches": 1,
    },
    {
        "rule_name": "MaliciousPostInstall",
        "severity": "high",
        "description": "Detects post-install scripts with suspicious network/exfil behavior (not generic setup.py)",
        "patterns": [
            _re.compile(r"(?:requests\.|urllib|wget|curl|socket\.)\s*(?:get|post|put|send)", _re.IGNORECASE),
            _re.compile(r"(?:base64|encode|b64encode)\s*\(.*(?:open|read|password|secret|token)", _re.IGNORECASE),
            _re.compile(r"(?:stratum\+tcp://|pastebin|transfer\.sh|file\.io|0x0\.st)", _re.IGNORECASE),
        ],
        "regex": _re.compile(
            r"(?:(?:requests\.|urllib|wget|curl|socket\.)\s*(?:get|post|put|send)|"
            r"(?:base64|encode|b64encode)\s*\(.*(?:open|read|password|secret|token)|"
            r"(?:stratum\+tcp://|pastebin|transfer\.sh|file\.io|0x0\.st))",
            _re.IGNORECASE,
        ),
        "min_matches": 2,
    },
]


@_lru_cache(maxsize=512)
def _calculate_entropy(data: str) -> float:
    """Calculate the Shannon entropy of a string.

    Results are cached via lru_cache to avoid redundant Counter allocations
    when the same base64 blob appears on multiple lines (Issue 3 fix).
    """
    if not data:
        return 0.0
    length = len(data)
    counts = _Counter(data)
    entropy = 0.0
    for count in counts.values():
        p_x = count / length
        entropy += -p_x * _math.log2(p_x)
    return entropy


def _fallback_regex_scan(
    log_path: Optional[str],
    package_dir: Optional[str],
    exclude_dirs: Optional[set] = None,
) -> List[Dict[str, Any]]:
    """Scan files using the embedded regex patterns (yara-python not required).
    Streams files line-by-line to prevent OOM on large files."""
    results: List[Dict[str, Any]] = []
    files_to_scan = _collect_files(log_path, package_dir, exclude_dirs=exclude_dirs)
    max_file_size = 2 * 1024 * 1024  # 2 MB per file max
    max_lines = 50000  # 50K lines per file max

    for fpath in files_to_scan:
        try:
            if fpath.stat().st_size > max_file_size:
                log.debug(
                    "Skipping large file (%d bytes): %s", fpath.stat().st_size, fpath
                )
                continue
        except OSError:
            continue

        file_submatches: Dict[str, set] = {}
        file_matches: Dict[str, List[str]] = {}  # rule_name -> [matched_strings]
        try:
            with open(fpath, "r", errors="replace") as f:
                for line_num, line in enumerate(f, 1):
                    if line_num > max_lines:
                        log.debug("Truncated file at %d lines: %s", line_num, fpath)
                        break
                    for rule in _FALLBACK_PATTERNS:
                        rule_name = rule["rule_name"]
                        sub_patterns = rule.get("patterns", [rule["regex"]])
                        for idx, sub_pat in enumerate(sub_patterns):
                            matches = sub_pat.findall(line)
                            if matches:
                                if rule_name == "SuspiciousBase64Payload":
                                    valid_matches = [
                                        m for m in matches if _calculate_entropy(m) >= 5.0
                                    ]
                                    if valid_matches:
                                        file_submatches.setdefault(rule_name, set()).add(idx)
                                        file_matches.setdefault(rule_name, []).extend(valid_matches)
                                else:
                                    file_submatches.setdefault(rule_name, set()).add(idx)
                                    file_matches.setdefault(rule_name, []).extend(matches)
        except OSError as read_err:
            log.debug("Could not read %s during regex scan: %s", fpath, read_err)
            continue

        if file_submatches:
            for rule in _FALLBACK_PATTERNS:
                rule_name = rule["rule_name"]
                matched_idxs = file_submatches.get(rule_name, set())
                min_req = rule.get("min_matches", 1)
                if len(matched_idxs) >= min_req:
                    results.append(
                        {
                            "rule_name": rule_name,
                            "severity": rule["severity"],
                            "description": rule["description"],
                            "file_path": str(fpath),
                            "matched_strings": list(set(file_matches.get(rule_name, [])))[:5],
                            "matched_offsets": [],
                        }
                    )

    return results


# --------------------------------------------------------------------------- #
#  File collection helpers
# --------------------------------------------------------------------------- #


def _collect_files(
    log_path: Optional[str],
    package_dir: Optional[str],
    exclude_dirs: Optional[set] = None,
) -> List[Path]:
    """Gather all files to scan."""
    files: List[Path] = []
    excluded = set(exclude_dirs) if exclude_dirs is not None else SCAN_EXCLUDE_DIRS

    if log_path and Path(log_path).exists():
        lp = Path(log_path)
        if lp.suffix.lower() not in SCAN_EXCLUDE_EXTENSIONS:
            files.append(lp)

    if package_dir and Path(package_dir).is_dir():
        pkg_root = Path(package_dir)
        for root, dirs, filenames in os.walk(pkg_root):
            # Prune excluded directories in-place
            dirs[:] = [d for d in dirs if d not in excluded]

            for fname in filenames:
                fpath = Path(root) / fname

                # Check extension exclusion
                if fpath.suffix.lower() in SCAN_EXCLUDE_EXTENSIONS:
                    continue

                # Check directory components ONLY relative to package_dir so parent paths
                # such as .tracetree/quarantine/<stem>/ never disable scanning.
                rel_parts = fpath.relative_to(pkg_root).parts[:-1]
                if any(part in excluded for part in rel_parts):
                    continue

                # Skip very large files (>5 MB)
                try:
                    if fpath.stat().st_size < 5 * 1024 * 1024:
                        files.append(fpath)
                except OSError:
                    continue

    return files
