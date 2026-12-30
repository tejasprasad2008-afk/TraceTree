"""TraceTree CI/CD gate.

A thin wrapper around the existing ``twig`` detonation engine that turns its
per-target 3-state verdict (exit code 0 CLEAN / 1 MALICIOUS / 2 NEEDS_REVIEW)
into a pass/warn/fail decision for a continuous-integration pipeline, and
aggregates per-target results into a single SARIF file for GitHub code scanning.

The engine does the behavioral detonation; this package only orchestrates,
decides, and reports.  It never re-implements detection.
"""

from ci.verdict import Verdict, TargetResult, GateDecision, decide

__all__ = ["Verdict", "TargetResult", "GateDecision", "decide"]
