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

    # 2e. Exec with argv[1] pointing to a writable prefix or a path written earlier in the run
    written_paths: Dict[str, List[int]] = {}
    for e in events:
        evt_type = (e.get("type") or "").lower()
        seq_id = e.get("sequence_id")
        if seq_id is None:
            seq_id = e.get("details", {}).get("sequence_id")
        if _is_write_intent(e):
            target = _get_target_path(e)
            if target:
                norm_p = os.path.normpath(target)
                written_paths.setdefault(norm_p, []).append(seq_id)
        elif evt_type == "execve":
            retval = e.get("retval")
            if retval is None:
                retval = e.get("details", {}).get("retval")
            if isinstance(retval, (int, float)) and retval < 0:
                continue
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
