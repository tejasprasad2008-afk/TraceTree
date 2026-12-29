"""Verdict model and the gate's decision logic.

Pure data + pure functions: no subprocess, no I/O.  This is the part the unit
tests pin down, because it is the contract a CI pipeline depends on.

The engine's 3-state exit code is authoritative:

    0 -> CLEAN         (risk low)
    1 -> MALICIOUS     (risk high / critical)
    2 -> NEEDS_REVIEW  (risk medium)

Any other exit code means the engine itself failed to produce a verdict
(crash, Docker missing, timeout) and is surfaced as ERROR.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class Verdict(str, Enum):
    """Per-target outcome, derived from the engine exit code."""

    CLEAN = "CLEAN"
    MALICIOUS = "MALICIOUS"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    ERROR = "ERROR"  # engine did not return a usable verdict

    @classmethod
    def from_exit_code(cls, exit_code: int) -> "Verdict":
        return {
            0: cls.CLEAN,
            1: cls.MALICIOUS,
            2: cls.NEEDS_REVIEW,
        }.get(exit_code, cls.ERROR)


# Exit code the gate process returns to CI.
GATE_PASS = 0
GATE_FAIL = 1


@dataclass
class TargetResult:
    """Outcome of detonating one target."""

    target: str
    ecosystem: str  # "npm" | "pypi" | "local"
    verdict: Verdict
    exit_code: int
    risk_score: Optional[str] = None  # e.g. "HIGH", "MEDIUM", "LOW"
    threats: List[Dict[str, Any]] = field(default_factory=list)
    report: Dict[str, Any] = field(default_factory=dict)
    sarif_path: Optional[str] = None
    duration_s: Optional[float] = None
    error: Optional[str] = None

    @property
    def spec(self) -> str:
        return f"{self.ecosystem}:{self.target}"


@dataclass
class GateDecision:
    """Overall CI outcome across every target."""

    passed: bool
    exit_code: int
    summary: str
    results: List[TargetResult]
    strict: bool = False

    @property
    def counts(self) -> Dict[str, int]:
        c = {v.value: 0 for v in Verdict}
        for r in self.results:
            c[r.verdict.value] += 1
        return c


def decide(
    results: List[TargetResult],
    *,
    strict: bool = False,
    fail_on_error: bool = True,
) -> GateDecision:
    """Collapse per-target verdicts into one CI outcome.

    Rules:
      * any MALICIOUS                      -> FAIL
      * any ERROR  and fail_on_error       -> FAIL
      * any NEEDS_REVIEW and strict        -> FAIL
      * any NEEDS_REVIEW and not strict    -> PASS (warn)
      * everything CLEAN                   -> PASS
    """
    counts = {v.value: 0 for v in Verdict}
    for r in results:
        counts[r.verdict.value] += 1

    reasons: List[str] = []
    fail = False

    if counts[Verdict.MALICIOUS.value]:
        fail = True
        reasons.append(f"{counts[Verdict.MALICIOUS.value]} MALICIOUS")
    if counts[Verdict.ERROR.value]:
        if fail_on_error:
            fail = True
            reasons.append(f"{counts[Verdict.ERROR.value]} ERROR")
        else:
            reasons.append(f"{counts[Verdict.ERROR.value]} ERROR (ignored)")
    if counts[Verdict.NEEDS_REVIEW.value]:
        if strict:
            fail = True
            reasons.append(f"{counts[Verdict.NEEDS_REVIEW.value]} NEEDS_REVIEW (strict)")
        else:
            reasons.append(f"{counts[Verdict.NEEDS_REVIEW.value]} NEEDS_REVIEW (warn)")
    if counts[Verdict.CLEAN.value]:
        reasons.append(f"{counts[Verdict.CLEAN.value]} CLEAN")

    if not results:
        summary = "no targets evaluated"
    else:
        summary = ("FAIL: " if fail else "PASS: ") + ", ".join(reasons)

    return GateDecision(
        passed=not fail,
        exit_code=GATE_FAIL if fail else GATE_PASS,
        summary=summary,
        results=results,
        strict=strict,
    )
