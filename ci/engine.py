"""Invoke the existing ``twig`` detonation engine on a single target.

This is the only module that shells out.  It builds the ``twig mcp`` command
line, runs it under the documented env contract, captures the 3-state exit
code and the JSON report on stdout, and hands back a :class:`TargetResult`.

The actual detection lives entirely in the engine; nothing here inspects
behavior.  ``run_target`` takes an injectable ``runner`` so the decision logic
can be unit-tested without Docker or a real engine.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import time
from dataclasses import dataclass
from typing import Callable, List, Optional, Sequence

from ci.targets import Target
from ci.verdict import TargetResult, Verdict

# Default engine invocation.  ``twig`` is the project's console-script
# (pyproject: ``twig = "cli:app"``); when it isn't on PATH the caller can point
# TRACETREE_TWIG at e.g. "./venv/bin/python3.14 cli.py".
_DEFAULT_TWIG = os.environ.get("TRACETREE_TWIG", "twig")


@dataclass
class RunOutput:
    """Raw result of one engine invocation."""

    exit_code: int
    stdout: str
    stderr: str


# A runner takes the argv and returns a RunOutput.  Swappable for tests.
Runner = Callable[[Sequence[str], float], RunOutput]


def _twig_argv() -> List[str]:
    """Split TRACETREE_TWIG into argv (supports "python cli.py" forms)."""
    return shlex.split(_DEFAULT_TWIG)


def _display_name(target: Target) -> str:
    """Name (with version, if any) used in results/SARIF for traceability."""
    return f"{target.name}@{target.version}" if target.version else target.name


# Keys a FINISHED ``twig mcp --output json`` report always carries.  Their
# presence is how we tell a real verdict apart from an engine/usage failure
# that merely shares an exit code.
_REPORT_MARKERS = ("ml_verdict", "risk_score")


def _is_completed_report(report: dict) -> bool:
    return isinstance(report, dict) and any(k in report for k in _REPORT_MARKERS)


def build_command(target: Target, *, allow_network: bool = False, timeout: int = 120) -> List[str]:
    """Build the ``twig mcp`` command line for a target.

    npm   -> ``twig mcp --npm <pkg>  --output json``
    local -> ``twig mcp --path <dir> --output json``
    pypi  -> not supported on the mcp detonation path (raises).
    """
    argv = _twig_argv() + ["mcp", "--output", "json", "--timeout", str(timeout)]
    if target.ecosystem == "npm":
        # Pin to the declared/resolved version so the engine detonates exactly
        # what the manifest requested, not the registry default.
        pkg = f"{target.name}@{target.version}" if target.version else target.name
        argv += ["--npm", pkg]
    elif target.ecosystem == "local":
        argv += ["--path", target.name]
    elif target.ecosystem == "pypi":
        raise ValueError(
            "pypi targets are not yet wired to the `twig mcp` detonation path; "
            "pass npm packages or local MCP server paths"
        )
    else:
        raise ValueError(f"unknown ecosystem: {target.ecosystem}")
    if allow_network:
        argv.append("--allow-network")
    return argv


def _subprocess_runner(argv: Sequence[str], timeout: float) -> RunOutput:
    env = dict(os.environ)
    # Honor the documented engine env contract.
    env.setdefault("DOCKER_HOST", "unix:///var/run/docker.sock")
    # The engine prints its JSON report through Rich; with no TTY (captured
    # output) Rich soft-wraps at 80 cols and would inject newlines mid-token,
    # corrupting the JSON.  Force a very wide console so the report stays on one
    # logical line.  (The fully robust fix is an engine-side raw emit; this is
    # the CI-side mitigation.)
    env["COLUMNS"] = "100000"
    env["TERM"] = "dumb"
    try:
        proc = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
        return RunOutput(proc.returncode, proc.stdout, proc.stderr)
    except subprocess.TimeoutExpired as e:
        return RunOutput(
            124,
            (e.stdout or "") if isinstance(e.stdout, str) else "",
            f"engine timed out after {timeout}s",
        )
    except FileNotFoundError as e:
        # Engine binary is absent.
        return RunOutput(127, "", f"engine not found: {e}")
    except OSError as e:
        # Engine exists but could not be launched (e.g. not executable ->
        # PermissionError, or any other spawn-time OSError).  Surface it as an
        # ERROR result instead of letting it abort the whole gate, so
        # --no-fail-on-error can still take effect.
        return RunOutput(126, "", f"engine could not be launched: {e}")


def _extract_json(stdout: str) -> dict:
    """Pull the JSON report object out of engine stdout.

    ``twig mcp --output json`` prints the report, but Rich panels may precede
    it.  Grab the last balanced top-level JSON object.
    """
    if not stdout:
        return {}
    # Fast path: whole stdout is JSON.
    try:
        return json.loads(stdout)
    except json.JSONDecodeError:
        pass
    # Rich panels may precede the report.  Scan each '{' and let the JSON
    # decoder parse one full value from there.  raw_decode is string- and
    # escape-aware, so braces inside a string literal (e.g. a description
    # `"has a { brace"`) do not break boundary detection the way naive brace
    # counting would.  Return the LAST object that parses to a dict — the
    # engine prints the report last.
    decoder = json.JSONDecoder()
    result: dict = {}
    i = stdout.find("{")
    while i != -1:
        try:
            obj, end = decoder.raw_decode(stdout, i)
        except json.JSONDecodeError:
            # Not a JSON object start here — try the next '{'.
            i = stdout.find("{", i + 1)
            continue
        if isinstance(obj, dict):
            result = obj
        # Resume scanning AFTER the decoded object so we never descend into its
        # own nested objects (which would overwrite the real report with, e.g.,
        # an empty `baseline_comparison: {}`).  The last complete TOP-LEVEL
        # object wins.
        i = stdout.find("{", end)
    return result


def run_target(
    target: Target,
    *,
    allow_network: bool = False,
    timeout: int = 120,
    runner: Optional[Runner] = None,
) -> TargetResult:
    """Detonate one target through the engine and build its TargetResult."""
    runner = runner or _subprocess_runner
    try:
        argv = build_command(target, allow_network=allow_network, timeout=timeout)
    except ValueError as e:
        return TargetResult(
            target=_display_name(target),
            ecosystem=target.ecosystem,
            verdict=Verdict.ERROR,
            exit_code=-1,
            error=str(e),
        )

    t0 = time.monotonic()
    # The engine runs TWO sandbox phases, each with its own per-phase limit:
    # fetch = max(timeout, 120)s, detonate = max(timeout, 90)s (mcp/sandbox.py).
    # The outer subprocess timeout must budget BOTH phases plus container
    # startup/cleanup, or a run that satisfies each per-phase limit still gets
    # killed here and mislabeled as a timeout ERROR.
    outer_timeout = max(timeout, 120) + max(timeout, 90) + 90  # phases + margin
    out = runner(argv, float(outer_timeout))
    dur = time.monotonic() - t0

    verdict = Verdict.from_exit_code(out.exit_code)
    report = _extract_json(out.stdout)

    # A 0/1/2 exit code is only a real verdict if the engine actually completed
    # an analysis and emitted its report.  The engine also exits 1 on a
    # missing-path / failed sandbox (no report -> would mislabel MALICIOUS and
    # ignore --no-fail-on-error) and exits 2 on a usage error (no report ->
    # would mislabel NEEDS_REVIEW and PASS by default).  Without a completed
    # report, downgrade to ERROR and keep the diagnostic.
    if verdict is not Verdict.ERROR and not _is_completed_report(report):
        verdict = Verdict.ERROR

    error = None
    if verdict is Verdict.ERROR:
        error = (
            out.stderr or out.stdout or "engine returned no completed verdict"
        ).strip()[:2000]

    return TargetResult(
        target=_display_name(target),
        ecosystem=target.ecosystem,
        verdict=verdict,
        exit_code=out.exit_code,
        risk_score=report.get("risk_score"),
        threats=report.get("threat_detections") or [],
        report=report,
        duration_s=round(dur, 2),
        error=error,
    )
