"""
SPDX-License-Identifier: Apache-2.0
Copyright (C) 2026 TraceTree Authors

Three-state verdict layer driven by hard evidence.
Evaluates deterministic security invariants for eBPF telemetry.
Returns state in {CLEAN, NEEDS_REVIEW, MALICIOUS}.
"""

import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from monitor.evidence import (
    EvidenceItem,
    extract_hard_evidence,
    _get_target_path,
    _is_writable_path,
    _is_write_intent,
)
from monitor.utils import BENIGN_BINARIES

CLEAN = "CLEAN"
NEEDS_REVIEW = "NEEDS_REVIEW"
MALICIOUS = "MALICIOUS"


@dataclass
class ThreeStateVerdict:
    """Three-state evaluation result conforming to hard-evidence invariants."""
    state: str  # "CLEAN", "NEEDS_REVIEW", "MALICIOUS"
    evidence: List[EvidenceItem]
    reasons: List[str]
    experimental_rf_probability: Optional[float] = None
    experimental: Dict[str, Any] = field(default_factory=dict)
    risk_score: float = 0.0

    def __post_init__(self):
        if not self.experimental:
            self.experimental = {
                "rf_probability": self.experimental_rf_probability,
                "label": "experimental",
            }
        if self.risk_score == 0.0:
            if self.state == MALICIOUS:
                self.risk_score = 100.0
            elif self.state == NEEDS_REVIEW:
                self.risk_score = 50.0
            else:
                self.risk_score = 0.0

    @property
    def is_malicious(self) -> bool:
        return self.state == MALICIOUS

    @property
    def is_needs_review(self) -> bool:
        return self.state == NEEDS_REVIEW

    @property
    def is_clean(self) -> bool:
        return self.state == CLEAN

    @property
    def ml_probability(self) -> Optional[float]:
        return self.experimental_rf_probability

    def __iter__(self):
        """Enable tuple unpacking: state, evidence, reasons = decide(...)"""
        yield self.state
        yield self.evidence
        yield self.reasons

    def __getitem__(self, key: str) -> Any:
        if hasattr(self, key):
            return getattr(self, key)
        if key in self.experimental:
            return self.experimental[key]
        raise KeyError(key)

    def get(self, key: str, default: Any = None) -> Any:
        if hasattr(self, key):
            return getattr(self, key)
        return self.experimental.get(key, default)


def _get_proc_ident(event: Dict[str, Any]) -> Any:
    """Return a process identity tuple using (tgid, start_time_ns) or fallback pid."""
    details = event.get("details", {})
    tgid = event.get("tgid")
    if tgid is None:
        tgid = details.get("tgid")
    start_ns = event.get("start_time_ns")
    if start_ns is None:
        start_ns = details.get("start_time_ns")
    if tgid is not None:
        return ("tgid", tgid, start_ns if start_ns is not None else 0)
    pid = event.get("pid")
    if pid is not None:
        if isinstance(pid, str) and pid.endswith("#pre_exec"):
            pid = pid[:-9]
        return ("pid", pid)
    return None


def decide(
    parsed_data: Optional[Dict[str, Any]] = None,
    graph_stats: Optional[Dict[str, Any]] = None,
    rf_probability: Optional[float] = None,
) -> ThreeStateVerdict:
    """
    Pure decision function implementing the three-state verdict logic.

    1. MALICIOUS: If monitor.evidence.extract_hard_evidence returns at least one item.
    2. NEEDS_REVIEW: If no hard evidence, but any of:
       - a temporal pattern fired,
       - a signature matched,
       - an execve_filename_unreadable flag together with an exec outside the benign list,
       - or a LOST record in the stream (telemetry gaps must never produce CLEAN).
    3. CLEAN: Otherwise.

    RF probability does NOT affect state and is returned as an experimental field.
    Process counts and total severity are not used.
    """
    pdata = parsed_data or {}
    gstats = graph_stats or {}
    events = pdata.get("events", [])
    flags = pdata.get("flags", [])

    # 1. Hard evidence check
    evidence = extract_hard_evidence(pdata)
    if evidence:
        reasons = [
            f"Hard evidence: {item.rule} ({item.id}) citing sequences {item.sequence_ids}"
            for item in evidence
        ]
        return ThreeStateVerdict(
            state=MALICIOUS,
            evidence=evidence,
            reasons=reasons,
            experimental_rf_probability=rf_probability,
            risk_score=100.0,
        )

    # 2. NEEDS_REVIEW checks
    review_reasons: List[str] = []

    # 2a. Temporal pattern fired
    has_temp = False
    if gstats.get("temporal_pattern_count", 0) > 0 or bool(gstats.get("temporal_patterns")):
        has_temp = True
    elif (
        pdata.get("stats", {}).get("temporal_pattern_count", 0) > 0
        or pdata.get("temporal_pattern_count", 0) > 0
        or bool(pdata.get("temporal_patterns"))
    ):
        has_temp = True
    elif events:
        try:
            from monitor.timeline import detect_temporal_patterns
            if detect_temporal_patterns(pdata):
                has_temp = True
        except Exception:
            pass

    if has_temp:
        review_reasons.append("Temporal execution pattern detected")

    # 2b. Signature matched
    has_sig = False
    if (
        gstats.get("signature_count", 0) > 0
        or bool(gstats.get("signature_matches"))
        or bool(gstats.get("signatures"))
    ):
        has_sig = True
    elif (
        pdata.get("stats", {}).get("signature_count", 0) > 0
        or bool(pdata.get("signature_matches"))
        or bool(pdata.get("signatures"))
    ):
        has_sig = True
    elif any(
        "signature" in f.lower() or f in ("after_gap_no_exec", "after_gap_unknown_origin")
        for f in flags
    ):
        has_sig = True

    if has_sig:
        review_reasons.append("Behavioral signature matched")

    # 2c. execve_filename_unreadable together with an exec outside the benign list
    has_unreadable = "execve_filename_unreadable" in flags or any(
        e.get("details", {}).get("execve_filename_unreadable") is True
        or (isinstance(e.get("flags"), list) and "execve_filename_unreadable" in e["flags"])
        or (isinstance(e.get("signature_tags"), list) and "execve_filename_unreadable" in e["signature_tags"])
        or (isinstance(e.get("details", {}).get("flags"), list) and "execve_filename_unreadable" in e["details"]["flags"])
        for e in events
    )

    has_non_benign_exec = False
    for e in events:
        if e.get("type") == "execve":
            if e.get("details", {}).get("execve_filename_unreadable"):
                continue
            target = (
                e.get("target")
                or e.get("details", {}).get("filename")
                or e.get("details", {}).get("path")
            )
            if target and target not in BENIGN_BINARIES:
                has_non_benign_exec = True
                break

    if has_unreadable and has_non_benign_exec:
        review_reasons.append(
            "execve_filename_unreadable flag with execution outside benign list"
        )

    # 2d. LOST record in stream (telemetry gaps must never produce CLEAN)
    has_lost = False
    for e in events:
        if (
            e.get("type") in ("lost", "TRACETREE_EVENT_LOST")
            or e.get("event_type") == 7
            or e.get("details", {}).get("lost_count", 0) > 0
        ):
            has_lost = True
            break
    if not has_lost:
        if pdata.get("lost_count", 0) > 0 or pdata.get("stats", {}).get("lost_count", 0) > 0:
            has_lost = True
        elif any("telemetry loss" in f.lower() or "lost" in f.lower() for f in flags):
            has_lost = True
        elif any(
            isinstance(p, dict) and p.get("type") == "gap"
            for p in pdata.get("processes", {}).values()
        ):
            has_lost = True
        elif gstats.get("lost_count", 0) > 0 or gstats.get("has_telemetry_gap"):
            has_lost = True

    if has_lost:
        review_reasons.append("Telemetry gap detected in stream (LOST record present)")

    # 2e & 2f. Exec with argv[1] pointing to writable/prior-written path,
    # or write to writable path -> later exec -> later read-only open by same process
    written_paths: Dict[str, List[int]] = {}
    written_writable: Dict[str, List[tuple]] = {}
    execs_by_proc: Dict[Any, List[tuple]] = {}
    for idx, e in enumerate(events):
        evt_type = (e.get("type") or "").lower()
        seq_id = e.get("sequence_id")
        if seq_id is None:
            seq_id = e.get("details", {}).get("sequence_id")
        if _is_write_intent(e):
            target = _get_target_path(e)
            if target:
                norm_p = os.path.normpath(target)
                written_paths.setdefault(norm_p, []).append(seq_id)
                if _is_writable_path(norm_p):
                    written_writable.setdefault(norm_p, []).append((idx, seq_id))
        elif evt_type == "execve":
            retval = e.get("retval")
            if retval is None:
                retval = e.get("details", {}).get("retval")
            if isinstance(retval, (int, float)) and retval < 0:
                continue
            proc_ident = _get_proc_ident(e)
            if proc_ident is not None:
                execs_by_proc.setdefault(proc_ident, []).append((idx, seq_id))
            argv_val = e.get("details", {}).get("argv") or e.get("argv") or ""
            argv_tokens = argv_val.split() if isinstance(argv_val, str) else list(argv_val)
            if len(argv_tokens) >= 2:
                first_tok = argv_tokens[0]
                second_tok = argv_tokens[1]
                if (
                    not first_tok.startswith("-")
                    and not second_tok.startswith("-")
                    and os.path.isabs(second_tok)
                ):
                    norm_second = os.path.normpath(second_tok)
                    is_abs_writable = _is_writable_path(norm_second)
                    prior_seqs = [
                        s
                        for s in written_paths.get(norm_second, [])
                        if s is not None and (seq_id is None or s < seq_id)
                    ]
                    is_prev_written = bool(prior_seqs) or (
                        seq_id is None and norm_second in written_paths
                    )
                    if is_abs_writable or is_prev_written:
                        exec_seqs = [seq_id] if seq_id is not None else []
                        cite_seqs = (prior_seqs + exec_seqs) if prior_seqs else exec_seqs
                        review_reasons.append(
                            f"Exec argv[1] references writable or prior-written path "
                            f"{norm_second} (sequences {cite_seqs})"
                        )
        elif evt_type in ("open", "openat", "openat2"):
            target = _get_target_path(e)
            proc_ident = _get_proc_ident(e)
            if target and proc_ident is not None:
                norm_p = os.path.normpath(target)
                writes = written_writable.get(norm_p, [])
                execs = execs_by_proc.get(proc_ident, [])
                if writes and execs:
                    # Find write -> later exec -> still-later read-only open
                    matched_exec_seq = None
                    matched_write_seqs: List[Any] = []
                    for e_idx, e_seq in reversed(execs):
                        if not (e_idx < idx and (seq_id is None or e_seq is None or e_seq < seq_id)):
                            continue
                        w_seqs = [
                            w_seq
                            for w_idx, w_seq in writes
                            if w_idx < e_idx and (e_seq is None or w_seq is None or w_seq < e_seq)
                        ]
                        if w_seqs:
                            matched_exec_seq = e_seq
                            matched_write_seqs = w_seqs
                            break
                    if matched_write_seqs:
                        review_reasons.append(
                            f"Writable path {norm_p} written (sequences {matched_write_seqs}), "
                            f"followed by exec (sequence {matched_exec_seq}), "
                            f"then read-only open by same process (sequence {seq_id})"
                        )

    if review_reasons:
        return ThreeStateVerdict(
            state=NEEDS_REVIEW,
            evidence=[],
            reasons=review_reasons,
            experimental_rf_probability=rf_probability,
            risk_score=50.0,
        )

    # 3. CLEAN
    return ThreeStateVerdict(
        state=CLEAN,
        evidence=[],
        reasons=["No hard evidence or suspicious patterns observed"],
        experimental_rf_probability=rf_probability,
        risk_score=0.0,
    )
