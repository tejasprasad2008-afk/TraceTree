"""TraceTree CI/CD gate — command-line entry point.

Detonates one or more dependency targets through the existing ``twig`` engine,
collapses the per-target 3-state verdicts into one CI outcome, prints a concise
summary table, and writes an aggregated SARIF file for GitHub code scanning.

Usage:
    python -m ci.gate npm:left-pad pypi-free-vpn local:./servers/my-mcp
    python -m ci.gate --list-file deps.txt --strict --sarif out.sarif
    python -m ci.gate --manifest package.json --sarif tracetree.sarif

Exit code: 0 = gate passed, 1 = gate failed (blocks the build).
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional, Sequence

from ci.engine import run_target
from ci.sarif import write_sarif
from ci.targets import Target, resolve_targets
from ci.verdict import GateDecision, TargetResult, Verdict, decide

_VERDICT_MARK = {
    Verdict.CLEAN: "PASS",
    Verdict.MALICIOUS: "FAIL",
    Verdict.NEEDS_REVIEW: "WARN",
    Verdict.ERROR: "ERR ",
}


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tracetree-gate",
        description="Block malicious dependencies in CI using the TraceTree detonation engine.",
    )
    p.add_argument("targets", nargs="*", help="Target specs, e.g. npm:left-pad pypi:requests local:./dir")
    p.add_argument("--list-file", help="File with one target spec per line (# comments allowed).")
    p.add_argument("--manifest", help="Dependency manifest: package.json, package-lock.json, or requirements.txt.")
    p.add_argument("--strict", action="store_true", help="Treat NEEDS_REVIEW as a failure (default: warn).")
    p.add_argument(
        "--no-fail-on-error",
        action="store_true",
        help="Do not fail the gate when the engine errors on a target (default: fail).",
    )
    p.add_argument("--allow-network", action="store_true", help="Pass --allow-network to the engine.")
    p.add_argument("--timeout", type=int, default=120, help="Per-target engine analysis timeout (seconds).")
    p.add_argument("--sarif", help="Write aggregated SARIF to this path.")
    p.add_argument("--json", dest="json_out", help="Write a machine-readable gate result JSON to this path.")
    p.add_argument("--quiet", action="store_true", help="Suppress the summary table.")
    return p


def _format_table(decision: GateDecision) -> str:
    rows = [("TARGET", "ECOSYSTEM", "VERDICT", "GATE", "RISK", "THREATS", "TIME")]
    for r in decision.results:
        rows.append(
            (
                r.target[:40],
                r.ecosystem,
                r.verdict.value,
                _VERDICT_MARK[r.verdict].strip(),
                (r.risk_score or "-"),
                str(len(r.threats)),
                (f"{r.duration_s:.1f}s" if r.duration_s is not None else "-"),
            )
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]

    def fmt(row: Sequence[str]) -> str:
        return "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row))

    lines = [fmt(rows[0]), "  ".join("-" * w for w in widths)]
    lines += [fmt(r) for r in rows[1:]]
    return "\n".join(lines)


def _result_to_dict(r: TargetResult) -> dict:
    return {
        "target": r.target,
        "ecosystem": r.ecosystem,
        "spec": r.spec,
        "verdict": r.verdict.value,
        "exit_code": r.exit_code,
        "risk_score": r.risk_score,
        "threat_count": len(r.threats),
        "duration_s": r.duration_s,
        "error": r.error,
    }


def run_gate(
    targets: List[Target],
    *,
    strict: bool = False,
    fail_on_error: bool = True,
    allow_network: bool = False,
    timeout: int = 120,
    runner=None,
) -> GateDecision:
    """Detonate every target and decide. ``runner`` is injectable for tests."""
    results: List[TargetResult] = []
    for t in targets:
        results.append(
            run_target(t, allow_network=allow_network, timeout=timeout, runner=runner)
        )
    return decide(results, strict=strict, fail_on_error=fail_on_error)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_parser().parse_args(argv)

    try:
        targets = resolve_targets(
            specs=list(args.targets),
            list_file=args.list_file,
            manifest=args.manifest,
        )
    except (OSError, ValueError, json.JSONDecodeError) as e:
        print(f"tracetree-gate: cannot resolve targets: {e}", file=sys.stderr)
        return 1

    if not targets:
        print("tracetree-gate: no targets given (pass specs, --list-file, or --manifest).", file=sys.stderr)
        return 1

    print(f"tracetree-gate: detonating {len(targets)} target(s) via the TraceTree engine...", file=sys.stderr)
    decision = run_gate(
        targets,
        strict=args.strict,
        fail_on_error=not args.no_fail_on_error,
        allow_network=args.allow_network,
        timeout=args.timeout,
    )

    if not args.quiet:
        print(_format_table(decision))
        print()
    print(f"tracetree-gate: {decision.summary}")

    if args.sarif:
        write_sarif(decision.results, args.sarif)
        print(f"tracetree-gate: wrote SARIF -> {args.sarif}", file=sys.stderr)

    if args.json_out:
        payload = {
            "passed": decision.passed,
            "exit_code": decision.exit_code,
            "strict": decision.strict,
            "summary": decision.summary,
            "counts": decision.counts,
            "results": [_result_to_dict(r) for r in decision.results],
        }
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        print(f"tracetree-gate: wrote result JSON -> {args.json_out}", file=sys.stderr)

    # GitHub Actions output (verdict + sarif path) when running in a step.
    _emit_gha_outputs(decision, args.sarif)

    return decision.exit_code


def _emit_gha_outputs(decision: GateDecision, sarif_path: Optional[str]) -> None:
    import os

    out = os.environ.get("GITHUB_OUTPUT")
    if not out:
        return
    # The gate runs from the TraceTree checkout, but the consumer's
    # upload-sarif step resolves paths against its own workspace.  Emit an
    # ABSOLUTE path so the SARIF is found regardless of each step's cwd.
    sarif_abs = os.path.abspath(sarif_path) if sarif_path else ""
    try:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(f"verdict={'pass' if decision.passed else 'fail'}\n")
            fh.write(f"passed={'true' if decision.passed else 'false'}\n")
            fh.write(f"sarif={sarif_abs}\n")
            c = decision.counts
            fh.write(f"malicious={c['MALICIOUS']}\n")
            fh.write(f"needs_review={c['NEEDS_REVIEW']}\n")
            fh.write(f"clean={c['CLEAN']}\n")
            fh.write(f"errors={c['ERROR']}\n")
    except OSError:
        pass


if __name__ == "__main__":
    raise SystemExit(main())
