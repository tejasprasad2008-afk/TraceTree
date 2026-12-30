"""Unit tests for the TraceTree CI/CD gate.

The engine itself is never run here: a fake runner stands in for ``twig mcp``,
returning canned exit codes + JSON reports, so the decision logic and SARIF
aggregation are tested in isolation (no Docker required).
"""

from __future__ import annotations

import json

import pytest

from ci.engine import RunOutput, build_command, run_target, _extract_json
from ci.gate import run_gate
from ci.sarif import aggregate, build_run
from ci.targets import Target, parse_spec, resolve_targets, from_manifest
from ci.verdict import GATE_FAIL, GATE_PASS, TargetResult, Verdict, decide


# --------------------------------------------------------------------------- #
#  Fake engine runner
# --------------------------------------------------------------------------- #
def make_runner(table):
    """Return a runner that maps a package name -> (exit_code, report dict)."""

    def _runner(argv, timeout):
        # argv = [...twig..., mcp, --output, json, --timeout, N, --npm/--path, NAME, ...]
        name = argv[-1]
        if "--npm" in argv:
            name = argv[argv.index("--npm") + 1]
        elif "--path" in argv:
            name = argv[argv.index("--path") + 1]
        exit_code, report = table[name]
        stdout = json.dumps(report) if report is not None else ""
        return RunOutput(exit_code, stdout, "" if exit_code in (0, 1, 2) else "boom")

    return _runner


def _report(target, risk, verdict, threats=None):
    return {
        "target": target,
        "risk_score": risk,
        "ml_verdict": verdict,
        "threat_detections": threats or [],
    }


# --------------------------------------------------------------------------- #
#  Verdict <- exit code
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "code,expected",
    [
        (0, Verdict.CLEAN),
        (1, Verdict.MALICIOUS),
        (2, Verdict.NEEDS_REVIEW),
        (3, Verdict.ERROR),
        (124, Verdict.ERROR),
        (127, Verdict.ERROR),
    ],
)
def test_verdict_from_exit_code(code, expected):
    assert Verdict.from_exit_code(code) == expected


# --------------------------------------------------------------------------- #
#  Decision logic
# --------------------------------------------------------------------------- #
def _r(verdict, exit_code):
    return TargetResult(target="p", ecosystem="npm", verdict=verdict, exit_code=exit_code)


def test_all_clean_passes():
    d = decide([_r(Verdict.CLEAN, 0), _r(Verdict.CLEAN, 0)])
    assert d.passed is True
    assert d.exit_code == GATE_PASS


def test_any_malicious_fails():
    d = decide([_r(Verdict.CLEAN, 0), _r(Verdict.MALICIOUS, 1)])
    assert d.passed is False
    assert d.exit_code == GATE_FAIL
    assert "MALICIOUS" in d.summary


def test_needs_review_warns_by_default():
    d = decide([_r(Verdict.CLEAN, 0), _r(Verdict.NEEDS_REVIEW, 2)])
    assert d.passed is True
    assert d.exit_code == GATE_PASS
    assert "warn" in d.summary


def test_needs_review_fails_in_strict():
    d = decide([_r(Verdict.NEEDS_REVIEW, 2)], strict=True)
    assert d.passed is False
    assert d.exit_code == GATE_FAIL
    assert "strict" in d.summary


def test_error_fails_by_default():
    d = decide([_r(Verdict.ERROR, 127)])
    assert d.passed is False
    assert d.exit_code == GATE_FAIL


def test_error_ignored_when_configured():
    d = decide([_r(Verdict.ERROR, 127), _r(Verdict.CLEAN, 0)], fail_on_error=False)
    assert d.passed is True
    assert d.exit_code == GATE_PASS
    assert "ignored" in d.summary


def test_malicious_wins_over_strict_needs_review():
    d = decide([_r(Verdict.MALICIOUS, 1), _r(Verdict.NEEDS_REVIEW, 2)], strict=True)
    assert d.passed is False


def test_counts():
    d = decide([_r(Verdict.CLEAN, 0), _r(Verdict.MALICIOUS, 1), _r(Verdict.NEEDS_REVIEW, 2)])
    assert d.counts == {"CLEAN": 1, "MALICIOUS": 1, "NEEDS_REVIEW": 1, "ERROR": 0}


# --------------------------------------------------------------------------- #
#  Command building
# --------------------------------------------------------------------------- #
def test_build_command_npm():
    argv = build_command(Target("npm", "left-pad"))
    assert "--npm" in argv and "left-pad" in argv
    assert "--output" in argv and "json" in argv
    assert "--allow-network" not in argv  # no network by default


def test_build_command_local():
    argv = build_command(Target("local", "./srv"))
    assert "--path" in argv and "./srv" in argv


def test_build_command_allow_network():
    argv = build_command(Target("npm", "x"), allow_network=True)
    assert "--allow-network" in argv


def test_build_command_pypi_rejected():
    with pytest.raises(ValueError):
        build_command(Target("pypi", "requests"))


# --------------------------------------------------------------------------- #
#  run_target with fake runner
# --------------------------------------------------------------------------- #
def test_run_target_clean():
    runner = make_runner({"ok-pkg": (0, _report("ok-pkg", "LOW", "CLEAN"))})
    r = run_target(Target("npm", "ok-pkg"), runner=runner)
    assert r.verdict == Verdict.CLEAN
    assert r.exit_code == 0
    assert r.risk_score == "LOW"
    assert r.threats == []


def test_run_target_malicious_with_threats():
    threats = [{"category": "CREDENTIAL_EXFILTRATION", "severity": "critical", "description": "read ~/.aws"}]
    runner = make_runner({"evil": (1, _report("evil", "CRITICAL", "MALICIOUS", threats))})
    r = run_target(Target("npm", "evil"), runner=runner)
    assert r.verdict == Verdict.MALICIOUS
    assert len(r.threats) == 1
    assert r.risk_score == "CRITICAL"


def test_run_target_needs_review():
    runner = make_runner({"meh": (2, _report("meh", "MEDIUM", "CLEAN"))})
    r = run_target(Target("npm", "meh"), runner=runner)
    assert r.verdict == Verdict.NEEDS_REVIEW


def test_run_target_engine_error_captures_stderr():
    runner = make_runner({"broke": (127, None)})
    r = run_target(Target("npm", "broke"), runner=runner)
    assert r.verdict == Verdict.ERROR
    assert r.error


def test_run_target_pypi_is_error_not_crash():
    r = run_target(Target("pypi", "requests"), runner=make_runner({}))
    assert r.verdict == Verdict.ERROR
    assert "pypi" in (r.error or "")


# --------------------------------------------------------------------------- #
#  JSON extraction (engine stdout may have Rich preamble)
# --------------------------------------------------------------------------- #
def test_extract_json_plain():
    assert _extract_json('{"a": 1}') == {"a": 1}


def test_extract_json_with_preamble():
    stdout = "╭─ panel ─╮\nsome rich text\n" + json.dumps({"risk_score": "LOW"})
    assert _extract_json(stdout) == {"risk_score": "LOW"}


def test_extract_json_empty():
    assert _extract_json("") == {}
    assert _extract_json("no json here") == {}


# --------------------------------------------------------------------------- #
#  End-to-end gate (fake runner)
# --------------------------------------------------------------------------- #
def test_run_gate_blocks_on_malicious():
    runner = make_runner(
        {
            "good": (0, _report("good", "LOW", "CLEAN")),
            "bad": (1, _report("bad", "HIGH", "MALICIOUS", [{"category": "COVERT_NETWORK_CALL"}])),
        }
    )
    d = run_gate([Target("npm", "good"), Target("npm", "bad")], runner=runner)
    assert d.passed is False
    assert d.exit_code == GATE_FAIL


def test_run_gate_passes_all_clean():
    runner = make_runner({"a": (0, _report("a", "LOW", "CLEAN")), "b": (0, _report("b", "LOW", "CLEAN"))})
    d = run_gate([Target("npm", "a"), Target("npm", "b")], runner=runner)
    assert d.passed is True


# --------------------------------------------------------------------------- #
#  SARIF aggregation
# --------------------------------------------------------------------------- #
def test_sarif_run_for_clean_target_has_verdict_result():
    r = TargetResult("ok", "npm", Verdict.CLEAN, 0, risk_score="LOW")
    run = build_run(r)
    assert run["tool"]["driver"]["name"] == "TraceTree"
    # even a clean target emits exactly one verdict-summary result
    assert any(res["ruleId"] == "tracetree/verdict" for res in run["results"])
    assert run["properties"]["verdict"] == "CLEAN"


def test_sarif_run_maps_severity_to_level():
    threats = [
        {"category": "CREDENTIAL_EXFILTRATION", "severity": "critical", "description": "x"},
        {"category": "WEAK_SIGNAL", "severity": "low", "description": "y"},
    ]
    r = TargetResult("evil", "npm", Verdict.MALICIOUS, 1, risk_score="CRITICAL", threats=threats)
    run = build_run(r)
    levels = {res["ruleId"]: res["level"] for res in run["results"]}
    assert levels["tracetree/credential-exfiltration"] == "error"
    assert levels["tracetree/weak-signal"] == "note"
    assert levels["tracetree/verdict"] == "error"  # malicious verdict


def test_sarif_aggregate_is_multi_run():
    results = [
        TargetResult("a", "npm", Verdict.CLEAN, 0),
        TargetResult("b", "npm", Verdict.MALICIOUS, 1, threats=[{"category": "C2"}]),
    ]
    doc = aggregate(results)
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"]) == 2
    # schema url present for code-scanning upload
    assert "sarif" in doc["$schema"]


# --------------------------------------------------------------------------- #
#  Target resolution
# --------------------------------------------------------------------------- #
def test_parse_spec_prefixes():
    assert parse_spec("npm:left-pad") == Target("npm", "left-pad")
    assert parse_spec("pypi:requests") == Target("pypi", "requests")
    assert parse_spec("local:./srv") == Target("local", "./srv")


def test_parse_spec_bare_defaults_npm():
    assert parse_spec("express") == Target("npm", "express")


def test_parse_spec_scoped_npm():
    # scoped package has no ecosystem prefix -> stays npm, name intact
    assert parse_spec("@modelcontextprotocol/server-github") == Target(
        "npm", "@modelcontextprotocol/server-github"
    )


def test_resolve_targets_dedupes():
    out = resolve_targets(specs=["npm:a", "a", "pypi:a"])
    # "npm:a" and bare "a" collapse; "pypi:a" is distinct
    assert out == [Target("npm", "a"), Target("pypi", "a")]


def test_from_manifest_package_json_keeps_version():
    import ci.targets as T

    out = T._from_package_json  # noqa: SLF001 — exercising the parser
    data = {"dependencies": {"left-pad": "^1.2.3"}, "devDependencies": {"jest": "29.0.0"}}
    import json as _json
    import tempfile
    import pathlib

    with tempfile.TemporaryDirectory() as d:
        p = pathlib.Path(d) / "package.json"
        p.write_text(_json.dumps(data))
        res = from_manifest(p)
    by = {t.name: t for t in res}
    assert by["left-pad"].version == "^1.2.3"  # declared range preserved
    assert by["jest"].version == "29.0.0"
    assert by["left-pad"].spec == "npm:left-pad@^1.2.3"


def test_from_manifest_requirements(tmp_path):
    p = tmp_path / "requirements.txt"
    p.write_text("requests==2.31.0\n# comment\nflask>=2.0\n-r other.txt\nnumpy\n")
    out = from_manifest(p)
    names = {t.name for t in out}
    assert names == {"requests", "flask", "numpy"}
    assert all(t.ecosystem == "pypi" for t in out)


# --------------------------------------------------------------------------- #
#  CodeRabbit PR #114 regression fixes
# --------------------------------------------------------------------------- #
def test_parse_spec_npm_version():
    assert parse_spec("npm:left-pad@2.0.0") == Target("npm", "left-pad", "2.0.0")
    assert parse_spec("left-pad@2.0.0") == Target("npm", "left-pad", "2.0.0")


def test_parse_spec_scoped_npm_with_version():
    # leading '@' is the scope; the later '@' is the version separator
    assert parse_spec("npm:@scope/pkg@1.0.0") == Target("npm", "@scope/pkg", "1.0.0")
    assert parse_spec("@scope/pkg") == Target("npm", "@scope/pkg", None)


def test_build_command_uses_version():
    argv = build_command(Target("npm", "left-pad", "2.0.0"))
    assert "left-pad@2.0.0" in argv


def test_lockfile_nested_node_modules():
    import json as _json
    import tempfile
    import pathlib

    lock = {
        "packages": {
            "node_modules/outer": {"version": "1.0.0"},
            "node_modules/outer/node_modules/@scope/inner": {"version": "2.5.0"},
        }
    }
    with tempfile.TemporaryDirectory() as d:
        p = pathlib.Path(d) / "package-lock.json"
        p.write_text(_json.dumps(lock))
        res = from_manifest(p)
    names = {t.name: t.version for t in res}
    assert names["outer"] == "1.0.0"
    # final node_modules component, scoped name intact — NOT "outer/node_modules/..."
    assert names["@scope/inner"] == "2.5.0"


def test_lockfile_v1_nested_dependencies():
    import json as _json
    import tempfile
    import pathlib

    lock = {
        "dependencies": {
            "outer": {
                "version": "1.0.0",
                "dependencies": {"inner": {"version": "2.0.0"}},
            }
        }
    }
    with tempfile.TemporaryDirectory() as d:
        p = pathlib.Path(d) / "package-lock.json"
        p.write_text(_json.dumps(lock))
        res = from_manifest(p)
    got = {t.name: t.version for t in res}
    assert got["outer"] == "1.0.0"
    assert got["inner"] == "2.0.0"  # nested v1 dependency reached


def test_extract_json_brace_inside_string():
    # a '}' inside a string literal must not end the object early
    stdout = 'preamble\n{"risk_score": "LOW", "note": "has a } brace and { too"}'
    assert _extract_json(stdout) == {"risk_score": "LOW", "note": "has a } brace and { too"}


def test_extract_json_last_object_wins():
    stdout = '{"a": 1}\nrich panel text\n{"risk_score": "HIGH"}'
    assert _extract_json(stdout) == {"risk_score": "HIGH"}


def test_extract_json_nested_does_not_overwrite_report():
    # the report's own nested objects must NOT replace the outer report
    stdout = 'preamble\n{"risk_score": "HIGH", "baseline_comparison": {}, "features": {"a": 1}}'
    out = _extract_json(stdout)
    assert out.get("risk_score") == "HIGH"  # outer verdict survives, not {}


def test_extract_json_nested_then_later_toplevel():
    stdout = '{"risk_score": "LOW", "x": {"y": 1}}\ntail\n{"risk_score": "HIGH", "z": {}}'
    # last complete TOP-LEVEL object wins; nested {} never clobbers it
    assert _extract_json(stdout) == {"risk_score": "HIGH", "z": {}}


def test_outer_timeout_budgets_both_phases():
    captured = {}

    def capture_runner(argv, timeout):
        captured["timeout"] = timeout
        return RunOutput(0, _json_report(), "")

    def _json_report():
        return json.dumps(_report("x", "LOW", "CLEAN"))

    run_target(Target("npm", "x"), timeout=120, runner=capture_runner)
    # fetch max(120,120)=120 + detonate max(120,90)=120 + 90 margin = 330
    assert captured["timeout"] == 330.0


def test_exit1_without_report_is_error_not_malicious():
    # missing path / failed sandbox exits 1 with no report
    runner = make_runner({"x": (1, {})})  # empty report
    r = run_target(Target("npm", "x"), runner=runner)
    assert r.verdict == Verdict.ERROR
    assert r.error


def test_exit2_without_report_is_error_not_needs_review():
    runner = make_runner({"x": (2, {})})  # usage error, no report
    r = run_target(Target("npm", "x"), runner=runner)
    assert r.verdict == Verdict.ERROR


def test_exit0_without_report_is_error():
    runner = make_runner({"x": (0, {})})
    r = run_target(Target("npm", "x"), runner=runner)
    assert r.verdict == Verdict.ERROR


def test_completed_report_still_trusted():
    # exit 1 WITH a real report is a genuine MALICIOUS verdict
    runner = make_runner({"x": (1, _report("x", "HIGH", "MALICIOUS"))})
    r = run_target(Target("npm", "x"), runner=runner)
    assert r.verdict == Verdict.MALICIOUS


def test_sarif_runs_have_distinct_automation_ids():
    results = [
        TargetResult("left-pad", "npm", Verdict.CLEAN, 0),
        TargetResult("@scope/pkg", "npm", Verdict.MALICIOUS, 1),
        TargetResult("requests", "pypi", Verdict.NEEDS_REVIEW, 2),
    ]
    doc = aggregate(results)
    ids = [run["automationDetails"]["id"] for run in doc["runs"]]
    assert len(ids) == len(set(ids))  # all distinct -> code-scanning accepts
    # scoped npm name kept intact by the trailing slash
    assert "tracetree/npm/@scope/pkg/" in ids


def test_run_target_permission_error_does_not_escape():
    def boom_runner(argv, timeout):
        raise AssertionError("runner should not raise; _subprocess_runner catches OSError")

    # Use the real subprocess runner path via a bogus non-executable engine.
    import os
    import stat
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        bogus = os.path.join(d, "not_exec")
        with open(bogus, "w") as fh:
            fh.write("#!/bin/sh\necho hi\n")
        os.chmod(bogus, stat.S_IRUSR)  # readable, NOT executable
        os.environ_bak = os.environ.get("TRACETREE_TWIG")
        try:
            import ci.engine as E

            out = E._subprocess_runner([bogus, "mcp"], 10.0)
            # PermissionError (not executable) is caught -> code 126, not raised
            assert out.exit_code in (126, 127)
            assert out.stderr
        finally:
            pass
