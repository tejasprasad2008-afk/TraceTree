"""Phase A parity tests: wrapper output must match direct function calls exactly.

LegsAnalyzer normally needs a live Ollama connection, so its tests mock the LLM
call (AIMeshOrchestrator._invoke_llm). StaticDisassemblyAnalyzer normally needs
radare2 and r2pipe, so its tests use a fake r2pipe module.
"""
import json
import sys
import os
import types

import pytest
import requests

# Resolve repo root so imports work regardless of invocation directory
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from monitor.analyzers.base import AnalyzerActions
from monitor.analyzers.yara_analyzer import YaraAnalyzer
from monitor.analyzers.syscall_analyzer import SyscallAnalyzer
from monitor.analyzers.rf_analyzer import RandomForestAnalyzer
from monitor.analyzers.legs_analyzer import LegsAnalyzer
from monitor.analyzers import static_disassembly_analyzer as sda
from monitor.analyzers.static_disassembly_analyzer import StaticDisassemblyAnalyzer
from orchestrator.ai_mesh import AIBadResponseError, AIConnectionRefusedError, AIMeshOrchestrator

from monitor.yara import scan_with_yara
from monitor.parser import parse_strace_log
from monitor.signatures import load_signatures, match_signatures
from ml.detector import detect_anomaly
from graph.builder import build_cascade_graph

LOGS_DIR = os.path.join(REPO_ROOT, "logs")
MALICIOUS_LOG = os.path.join(LOGS_DIR, "malicious_pkg_pip_strace.log")
BENIGN_LOG = os.path.join(LOGS_DIR, "benign_pkg_pip_strace.log")


def _require_log(path: str):
    if not os.path.exists(path):
        pytest.skip(f"log not found: {path}")


# --------------------------------------------------------------------------- #
# YaraAnalyzer
# --------------------------------------------------------------------------- #

class TestYaraAnalyzer:
    def _run(self, log_path: str, sample_id: str = "test"):
        actions = AnalyzerActions(bus=None)
        YaraAnalyzer().analyze(sample_id, {"log_path": log_path}, actions)
        assert len(actions.findings) == 1
        return actions.findings[0]

    def test_malicious_raw_output_matches_direct(self):
        _require_log(MALICIOUS_LOG)
        direct = scan_with_yara(log_path=MALICIOUS_LOG, package_dir=None)
        finding = self._run(MALICIOUS_LOG)
        assert finding.raw_output == direct, (
            f"YaraAnalyzer raw_output diverged from direct call.\n"
            f"direct={direct}\nwrapper={finding.raw_output}"
        )

    def test_benign_raw_output_matches_direct(self):
        _require_log(BENIGN_LOG)
        direct = scan_with_yara(log_path=BENIGN_LOG, package_dir=None)
        finding = self._run(BENIGN_LOG)
        assert finding.raw_output == direct

    def test_malicious_verdict(self):
        _require_log(MALICIOUS_LOG)
        finding = self._run(MALICIOUS_LOG)
        direct = scan_with_yara(log_path=MALICIOUS_LOG, package_dir=None)
        expected_verdict = "MALICIOUS" if direct else "BENIGN"
        assert finding.verdict == expected_verdict

    def test_no_package_dir_defaults_none(self):
        """Confirm omitting package_dir from inputs uses None, not ''."""
        _require_log(BENIGN_LOG)
        actions = AnalyzerActions()
        YaraAnalyzer().analyze("t", {"log_path": BENIGN_LOG}, actions)
        # If this runs without error, None handling is correct
        assert len(actions.findings) == 1


# --------------------------------------------------------------------------- #
# SyscallAnalyzer
# --------------------------------------------------------------------------- #

class TestSyscallAnalyzer:
    def _run(self, log_path: str, sample_id: str = "test"):
        actions = AnalyzerActions(bus=None)
        SyscallAnalyzer().analyze(sample_id, {"log_path": log_path}, actions)
        assert len(actions.findings) == 1
        return actions.findings[0]

    def test_malicious_raw_output_matches_direct(self):
        _require_log(MALICIOUS_LOG)
        parsed_direct = parse_strace_log(MALICIOUS_LOG)
        sigs = load_signatures()
        sig_matches_direct = match_signatures(parsed_direct, sigs)

        finding = self._run(MALICIOUS_LOG)
        assert finding.raw_output["parsed"] == parsed_direct, "parsed_data diverged"
        assert finding.raw_output["sig_matches"] == sig_matches_direct, "sig_matches diverged"

    def test_benign_raw_output_matches_direct(self):
        _require_log(BENIGN_LOG)
        parsed_direct = parse_strace_log(BENIGN_LOG)
        sigs = load_signatures()
        sig_matches_direct = match_signatures(parsed_direct, sigs)

        finding = self._run(BENIGN_LOG)
        assert finding.raw_output["parsed"] == parsed_direct
        assert finding.raw_output["sig_matches"] == sig_matches_direct

    def test_sig_matches_available_for_graph_builder(self):
        """sig_matches from raw_output must be passable to build_cascade_graph."""
        _require_log(MALICIOUS_LOG)
        finding = self._run(MALICIOUS_LOG)
        parsed = finding.raw_output["parsed"]
        sig_matches = finding.raw_output["sig_matches"]
        # build_cascade_graph should not raise with these values
        graph_data = build_cascade_graph(parsed, sig_matches)
        assert graph_data is not None


# --------------------------------------------------------------------------- #
# RandomForestAnalyzer
# --------------------------------------------------------------------------- #

class TestRandomForestAnalyzer:
    def _inputs(self, log_path: str) -> dict:
        parsed = parse_strace_log(log_path)
        sigs = load_signatures()
        sig_matches = match_signatures(parsed, sigs)
        graph_data = build_cascade_graph(parsed, sig_matches)
        return {"graph_data": graph_data, "parsed_data": parsed}

    def _run(self, log_path: str, sample_id: str = "test"):
        inputs = self._inputs(log_path)
        actions = AnalyzerActions(bus=None)
        RandomForestAnalyzer().analyze(sample_id, inputs, actions)
        assert len(actions.findings) == 1
        return actions.findings[0], inputs

    def test_malicious_raw_output_matches_direct(self):
        _require_log(MALICIOUS_LOG)
        finding, inputs = self._run(MALICIOUS_LOG)
        direct = detect_anomaly(inputs["graph_data"], inputs["parsed_data"])
        assert finding.raw_output == direct, (
            f"RandomForestAnalyzer raw_output diverged.\n"
            f"direct={direct}\nwrapper={finding.raw_output}"
        )

    def test_benign_raw_output_matches_direct(self):
        _require_log(BENIGN_LOG)
        finding, inputs = self._run(BENIGN_LOG)
        direct = detect_anomaly(inputs["graph_data"], inputs["parsed_data"])
        assert finding.raw_output == direct

    def test_malicious_verdict_matches_direct(self):
        _require_log(MALICIOUS_LOG)
        finding, inputs = self._run(MALICIOUS_LOG)
        direct = detect_anomaly(inputs["graph_data"], inputs["parsed_data"])
        expected = "MALICIOUS" if direct.is_malicious else "BENIGN"
        assert finding.verdict == expected

    def test_benign_verdict_matches_direct(self):
        _require_log(BENIGN_LOG)
        finding, inputs = self._run(BENIGN_LOG)
        direct = detect_anomaly(inputs["graph_data"], inputs["parsed_data"])
        expected = "MALICIOUS" if direct.is_malicious else "BENIGN"
        assert finding.verdict == expected

    def test_confidence_is_ml_probability(self):
        _require_log(MALICIOUS_LOG)
        finding, inputs = self._run(MALICIOUS_LOG)
        direct = detect_anomaly(inputs["graph_data"], inputs["parsed_data"])
        # AnomalyVerdict: ml_probability is attribute, risk_score is tuple[1]
        expected_conf = float(direct.ml_probability) if direct.ml_probability is not None else float(direct.risk_score) / 100.0
        assert abs(finding.confidence - expected_conf) < 1e-9


# --------------------------------------------------------------------------- #
# LegsAnalyzer (LLM calls mocked)
# --------------------------------------------------------------------------- #

LEGS_PARSED_EVENTS = [
    {"pid": 100, "type": "execve", "target": "/bin/sh", "severity": 3},
    {"pid": 101, "type": "connect", "target": "10.0.0.5:4444", "severity": 8},
    {"pid": 101, "type": "openat", "target": "/tmp/x", "severity": 1},
]
LEGS_FEATURE_VECTOR = {"node_count": 3, "edge_count": 2, "network_connections": 1}
LEGS_MATCHED_RULE = {
    "rule_name": "reverse_shell",
    "severity": 5.0,
    "all_signatures": ["reverse_shell"],
}
LEGS_METADATA = {"name": "example-pkg", "type": "pip"}


def _fake_llm(triage_response):
    """Return a fake _invoke_llm that answers each Legs prompt with a fixed dict."""
    calls = []

    def fake(self, prompt):
        if "Forensic Syscall Analyst" in prompt:
            calls.append("syscall")
            return {"is_suspicious": True, "explanation": "spawns a shell", "urgency": "HIGH"}
        if "Feature Vector Translator" in prompt:
            calls.append("feature_vector")
            return {
                "prediction_validation": "one outbound connection",
                "suspected_threat_vector": "network",
                "risk_multiplier": 1.5,
            }
        if "False Positive Juror" in prompt:
            calls.append("triage")
            return dict(triage_response)
        raise AssertionError(f"unexpected prompt: {prompt[:80]}")

    return fake, calls


class TestLegsAnalyzer:
    def _inputs(self, **overrides) -> dict:
        inputs = {
            "parsed_events": LEGS_PARSED_EVENTS,
            "feature_vector": LEGS_FEATURE_VECTOR,
            "matched_rule": LEGS_MATCHED_RULE,
            "package_metadata": LEGS_METADATA,
        }
        inputs.update(overrides)
        return inputs

    def _run(self, inputs: dict, sample_id: str = "test", **kwargs):
        actions = AnalyzerActions(bus=None)
        LegsAnalyzer(**kwargs).analyze(sample_id, inputs, actions)
        assert len(actions.findings) == 1
        return actions.findings[0]

    def test_raw_output_matches_direct(self, monkeypatch):
        fake, _ = _fake_llm({"verdict": "SUSPICIOUS", "confidence": 0.9, "reasoning": "outbound shell"})
        prompts = []

        def recording(self, prompt):
            prompts.append(prompt)
            return fake(self, prompt)

        monkeypatch.setattr(AIMeshOrchestrator, "_invoke_llm", recording)

        inputs = self._inputs()
        finding = self._run(inputs)
        wrapper_prompts = list(prompts)
        prompts.clear()

        orch = AIMeshOrchestrator()
        assert finding.raw_output["syscall_summary"] == orch.simplify_syscall_log(LEGS_PARSED_EVENTS)
        assert finding.raw_output["fv_description"] == orch.describe_feature_vector(LEGS_FEATURE_VECTOR)
        assert finding.raw_output["triage"] == orch.triage_false_positive(LEGS_MATCHED_RULE, LEGS_METADATA)

        # The fake answers by prompt kind, so also check that the inputs reached the prompts.
        assert wrapper_prompts == prompts
        syscall_prompt, feature_prompt, triage_prompt = wrapper_prompts
        assert "10.0.0.5:4444" in syscall_prompt
        assert "node_count" in feature_prompt
        assert "reverse_shell" in triage_prompt and "example-pkg" in triage_prompt

    def test_suspicious_triage_is_malicious(self, monkeypatch):
        fake, calls = _fake_llm({"verdict": "SUSPICIOUS", "confidence": 0.9, "reasoning": "outbound shell"})
        monkeypatch.setattr(AIMeshOrchestrator, "_invoke_llm", fake)

        finding = self._run(self._inputs(), sample_id="sample-1")
        assert calls == ["syscall", "feature_vector", "triage"]
        assert finding.analyzer_name == "legs_triage"
        assert finding.sample_id == "sample-1"
        assert finding.verdict == "MALICIOUS"
        assert finding.confidence == 0.9
        assert finding.evidence == ["outbound shell"]
        assert finding.model_version == AIMeshOrchestrator().model

    def test_false_positive_triage_is_benign(self, monkeypatch):
        fake, _ = _fake_llm({"verdict": "FALSE_POSITIVE", "confidence": 0.8, "reasoning": "known installer"})
        monkeypatch.setattr(AIMeshOrchestrator, "_invoke_llm", fake)

        finding = self._run(self._inputs())
        assert finding.verdict == "BENIGN"
        assert finding.confidence == 0.8
        assert finding.evidence == ["known installer"]

    def test_hard_block_skips_triage_llm(self, monkeypatch):
        fake, calls = _fake_llm({"verdict": "FALSE_POSITIVE", "confidence": 0.99, "reasoning": "ignored"})
        monkeypatch.setattr(AIMeshOrchestrator, "_invoke_llm", fake)

        rule = dict(LEGS_MATCHED_RULE, severity=9.0)
        finding = self._run(self._inputs(matched_rule=rule))
        assert "triage" not in calls
        assert finding.verdict == "MALICIOUS"
        assert finding.confidence == 1.0

    def test_optional_inputs_default_to_empty(self, monkeypatch):
        fake, calls = _fake_llm({"verdict": "SUSPICIOUS", "confidence": 0.9, "reasoning": "unused"})
        monkeypatch.setattr(AIMeshOrchestrator, "_invoke_llm", fake)

        inputs = {"parsed_events": LEGS_PARSED_EVENTS, "feature_vector": LEGS_FEATURE_VECTOR}
        finding = self._run(inputs)
        # With no matched rule there is no concrete detection, so triage
        # resolves deterministically without asking the LLM.
        assert "triage" not in calls
        assert finding.verdict == "BENIGN"
        assert finding.raw_output["triage"] == AIMeshOrchestrator().triage_false_positive({}, {})

    def test_model_override_sets_model_version(self, monkeypatch):
        fake, _ = _fake_llm({"verdict": "SUSPICIOUS", "confidence": 0.9, "reasoning": "x"})
        monkeypatch.setattr(AIMeshOrchestrator, "_invoke_llm", fake)

        finding = self._run(self._inputs(), model="custom-model:1b")
        assert finding.model_version == "custom-model:1b"

    def test_offline_llm_raises_and_reports_no_finding(self, monkeypatch):
        def refuse(self, *args, **kwargs):
            raise requests.exceptions.ConnectionError("connection refused")

        monkeypatch.setattr(AIMeshOrchestrator, "_invoke_with_retry", refuse)

        actions = AnalyzerActions(bus=None)
        with pytest.raises(AIConnectionRefusedError):
            LegsAnalyzer().analyze("test", self._inputs(), actions)
        assert actions.findings == []

    def test_empty_llm_response_keeps_the_detection(self, monkeypatch):
        monkeypatch.setattr(AIMeshOrchestrator, "_invoke_llm", lambda self, prompt: {})

        finding = self._run(self._inputs())
        assert finding.raw_output["syscall_summary"]["explanation"] == "Deterministic fallback: No LLM response."
        assert finding.raw_output["fv_description"]["suspected_threat_vector"] == "UNKNOWN"
        # An empty answer must not clear a matched rule as a false positive.
        assert finding.verdict == "MALICIOUS"
        assert finding.confidence == 0.5
        assert finding.evidence == ["No reasoning provided"]

    def test_null_triage_response_raises(self, monkeypatch):
        monkeypatch.setattr(AIMeshOrchestrator, "_invoke_llm", lambda self, prompt: None)

        actions = AnalyzerActions(bus=None)
        with pytest.raises(AIBadResponseError, match="non-dict"):
            LegsAnalyzer().analyze("test", self._inputs(), actions)
        assert actions.findings == []


# --------------------------------------------------------------------------- #
# StaticDisassemblyAnalyzer (radare2 / r2pipe faked)
# --------------------------------------------------------------------------- #

FAKE_SYMBOLS = [
    {"name": "sym.helper", "type": "FUNC", "paddr": 0x500},
    {"name": "sym.main", "type": "FUNC", "paddr": 0x400},
]
FAKE_INSNS = [
    {"offset": 0x400, "disasm": "push rbp", "type": "push", "bytes": "55"},
    {"offset": 0x401, "disasm": "mov rbp, rsp", "type": "mov", "bytes": "4889e5"},
]


class _FakeR2:
    def __init__(self, path, commands, replies):
        self.path = path
        self.commands = commands
        self.replies = replies

    def cmd(self, command):
        self.commands.append(command)
        for prefix, reply in self.replies.items():
            if command.startswith(prefix):
                return reply
        if command == "isj":
            return json.dumps(FAKE_SYMBOLS)
        if command.startswith("pdj "):
            return json.dumps(FAKE_INSNS)
        return ""

    def quit(self):
        self.commands.append("quit")


@pytest.fixture
def r2_replies():
    """Raw r2 output by command prefix, replacing the default answers."""
    return {}


@pytest.fixture
def fake_r2(monkeypatch, r2_replies):
    """Pretend radare2 is installed and replace r2pipe with a fake module."""
    commands: list[str] = []
    module = types.ModuleType("r2pipe")
    module.open = lambda path, flags=None: _FakeR2(path, commands, r2_replies)
    monkeypatch.setitem(sys.modules, "r2pipe", module)
    monkeypatch.setattr(sda, "_R2_BIN", "/usr/bin/r2")
    return commands


@pytest.fixture
def elf_file(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"\x7fELF" + b"\x00" * 60)
    return str(path)


class TestStaticDisassemblyAnalyzer:
    def _run(self, inputs: dict, sample_id: str = "test"):
        actions = AnalyzerActions(bus=None)
        StaticDisassemblyAnalyzer().analyze(sample_id, inputs, actions)
        assert len(actions.findings) == 1
        return actions.findings[0]

    def test_raw_output_matches_direct(self, fake_r2, elf_file):
        direct = sda.disassemble_at(elf_file, offset=None, max_insns=32)
        finding = self._run({"file_path": elf_file})
        assert finding.raw_output == direct
        assert direct["error"] is None

    def test_annotates_disassembly(self, fake_r2, elf_file):
        finding = self._run({"file_path": elf_file}, sample_id="sample-1")
        assert finding.analyzer_name == "static_disassembly"
        assert finding.sample_id == "sample-1"
        assert finding.verdict == "ANNOTATED"
        assert finding.confidence == 0.0
        assert finding.model_version == "r2-headless"
        assert finding.tags == ["static", "disassembly"]
        # Offset resolved from the "main" symbol in the symbol table.
        assert finding.raw_output["offset_used"] == 0x400
        assert finding.evidence == [
            "offset_0x400 @ 0x400:",
            "  0x400  push rbp",
            "  0x401  mov rbp, rsp",
        ]
        assert "pdj 32 @ 1024" in fake_r2

    def test_explicit_offset_and_max_insns(self, fake_r2, elf_file):
        finding = self._run({"file_path": elf_file, "offset": 0x10, "max_insns": 4})
        assert finding.raw_output["offset_used"] == 0x10
        assert "isj" not in fake_r2
        assert "pdj 4 @ 16" in fake_r2

    def test_non_binary_file_reports_error(self, fake_r2, tmp_path):
        script = tmp_path / "setup.py"
        script.write_text("print('hello')\n")
        finding = self._run({"file_path": str(script)})
        assert finding.verdict == "ANNOTATED"
        assert finding.confidence == 0.0
        assert finding.tags == ["static", "error"]
        assert finding.evidence[0].startswith("error: not a supported binary")
        assert fake_r2 == []  # r2 is never opened for non-binaries

    def test_missing_file_reports_error(self, fake_r2, tmp_path):
        missing = str(tmp_path / "nope.bin")
        finding = self._run({"file_path": missing})
        assert finding.tags == ["static", "error"]
        assert finding.evidence == [f"error: file not found: {missing}"]

    def test_bad_disassembly_json_reports_error(self, fake_r2, r2_replies, elf_file):
        r2_replies["pdj "] = "[{not json"
        finding = self._run({"file_path": elf_file})
        assert finding.tags == ["static", "error"]
        assert finding.evidence[0].startswith("error: pdj parse error:")
        assert fake_r2.count("quit") == 1

    @pytest.mark.parametrize("symbols", ["[{not json", "[]", ""], ids=["bad-json", "empty-list", "no-output"])
    def test_unusable_symbol_table_reports_error(self, fake_r2, r2_replies, elf_file, symbols):
        r2_replies["isj"] = symbols
        finding = self._run({"file_path": elf_file})
        assert finding.tags == ["static", "error"]
        assert finding.evidence == ["error: could not resolve a disassembly offset (no symbols, no YARA offset)"]
        assert fake_r2 == ["isj", "quit"]  # closed cleanly, nothing disassembled

    def test_radare2_is_closed_when_a_command_raises(self, fake_r2, elf_file, monkeypatch):
        def boom(self, command):
            raise RuntimeError("r2 pipe broke")

        monkeypatch.setattr(_FakeR2, "cmd", boom)

        result = sda.disassemble_at(elf_file)

        assert result["error"] == "r2 pipe broke"
        assert fake_r2 == ["quit"]

    def test_file_over_size_limit_is_not_opened(self, fake_r2, elf_file, monkeypatch):
        size = os.path.getsize(elf_file)
        monkeypatch.setattr(sda, "MAX_DISASSEMBLY_BYTES", size)
        assert self._run({"file_path": elf_file}).tags == ["static", "disassembly"]

        fake_r2.clear()
        monkeypatch.setattr(sda, "MAX_DISASSEMBLY_BYTES", size - 1)
        finding = self._run({"file_path": elf_file})
        assert finding.evidence == [f"error: file exceeds disassembly limit of {size - 1} bytes"]
        assert fake_r2 == []

    def test_size_limit_is_50_mb(self):
        assert sda.MAX_DISASSEMBLY_BYTES == 50 * 1024 * 1024

    def test_max_insns_is_capped(self, fake_r2, r2_replies, elf_file):
        r2_replies["pdj "] = json.dumps(FAKE_INSNS * sda.MAX_INSTRUCTIONS)
        finding = self._run({"file_path": elf_file, "max_insns": 100_000})
        assert f"pdj {sda.MAX_INSTRUCTIONS} @ 1024" in fake_r2
        assert len(finding.raw_output["instructions"]) == sda.MAX_INSTRUCTIONS

    def test_requires_r2_on_path(self, monkeypatch):
        monkeypatch.setattr(sda, "_R2_BIN", None)
        with pytest.raises(RuntimeError, match="radare2 not found"):
            StaticDisassemblyAnalyzer()
