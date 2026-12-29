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


def build_command(target: Target, *, allow_network: bool = False, timeout: int = 120) -> List[str]:
    """Build the ``twig mcp`` command line for a target.

    npm   -> ``twig mcp --npm <pkg>  --output json``
    local -> ``twig mcp --path <dir> --output json``
    pypi  -> not supported on the mcp detonation path (raises).
    """
    argv = _twig_argv() + ["mcp", "--output", "json", "--timeout", str(timeout)]
    if target.ecosystem == "npm":
        argv += ["--npm", target.name]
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
        return RunOutput(127, "", f"engine not found: {e}")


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
    # Find the last top-level {...} block.
    depth = 0
    start = -1
    candidate = ""
    for i, ch in enumerate(stdout):
        if ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            if depth > 0:
                depth -= 1
                if depth == 0 and start >= 0:
                    candidate = stdout[start : i + 1]
    if candidate:
        try:
            return json.loads(candidate)
        except json.JSONDecodeError:
            return {}
    return {}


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
            target=target.name,
            ecosystem=target.ecosystem,
            verdict=Verdict.ERROR,
            exit_code=-1,
            error=str(e),
        )

    t0 = time.monotonic()
    # Give the engine subprocess a little longer than its own analysis timeout.
    out = runner(argv, float(timeout + 60))
    dur = time.monotonic() - t0

    verdict = Verdict.from_exit_code(out.exit_code)
    report = _extract_json(out.stdout)
    error = None
    if verdict is Verdict.ERROR:
        error = (out.stderr or out.stdout or "engine returned no verdict").strip()[:2000]

    return TargetResult(
        target=target.name,
        ecosystem=target.ecosystem,
        verdict=verdict,
        exit_code=out.exit_code,
        risk_score=report.get("risk_score"),
        threats=report.get("threat_detections") or [],
        report=report,
        duration_s=round(dur, 2),
        error=error,
    )
