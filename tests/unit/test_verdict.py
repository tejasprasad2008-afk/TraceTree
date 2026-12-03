"""
SPDX-License-Identifier: Apache-2.0
Copyright (C) 2026 TraceTree Authors

Unit tests for the three-state verdict layer.
Tests deterministic invariants:
- Each state (CLEAN, NEEDS_REVIEW, MALICIOUS) reached by synthetic cases
- A LOST record forces NEEDS_REVIEW
- RF probability changes do not change the state
- Receipt formatting for eBPF three states vs strace two-state behavior
- Non-interactive exit codes (0 for CLEAN, 2 for NEEDS_REVIEW, 1 for MALICIOUS)
"""

import os
import glob
import json
import pytest
from unittest.mock import patch, MagicMock
from typer.testing import CliRunner

from monitor.verdict import decide, CLEAN, NEEDS_REVIEW, MALICIOUS, ThreeStateVerdict
from monitor.evidence import EvidenceItem
from orchestrator.ai_mesh import build_behavior_receipt, render_terminal_receipt
from cli import app


class TestThreeStateVerdictSyntheticCases:
    """Tests that each of the three states is cleanly reached by synthetic cases."""

    def test_clean_state_benign_workload(self):
        parsed_data = {
            "events": [
                {
                    "sequence_id": 1,
                    "type": "execve",
                    "target": "/usr/bin/ls",
                    "details": {"retval": 0},
                },
                {
                    "sequence_id": 2,
                    "type": "openat",
                    "target": "/etc/hosts",
                    "details": {"flags": 0, "retval": 3},
                },
            ],
            "flags": [],
            "stats": {"temporal_pattern_count": 0, "signature_count": 0},
        }
        verdict = decide(parsed_data, graph_stats={"temporal_pattern_count": 0}, rf_probability=0.1)
        assert verdict.state == CLEAN
        assert verdict.is_clean is True
        assert verdict.is_malicious is False
        assert verdict.is_needs_review is False
        assert len(verdict.evidence) == 0
        assert verdict.experimental_rf_probability == 0.1

    def test_malicious_state_driven_by_hard_evidence(self):
        # Case A: Exec writable path (/tmp/evil)
        parsed_tmp = {
            "events": [
                {
                    "sequence_id": 1,
                    "type": "execve",
                    "target": "/tmp/evil",
                    "details": {"retval": 0},
                }
            ]
        }
        v_tmp = decide(parsed_tmp)
        assert v_tmp.state == MALICIOUS
        assert v_tmp.is_malicious is True
        assert len(v_tmp.evidence) == 1
        assert v_tmp.evidence[0].rule == "exec_writable_path"

        # Case B: Cloud metadata connect (169.254.169.254)
        parsed_meta = {
            "events": [
                {
                    "sequence_id": 5,
                    "type": "connect",
                    "target": "169.254.169.254:80",
                    "details": {"destination": "169.254.169.254:80"},
                }
            ]
        }
        v_meta = decide(parsed_meta)
        assert v_meta.state == MALICIOUS
        assert len(v_meta.evidence) == 1
        assert v_meta.evidence[0].rule == "connect_public_or_metadata"

    def test_needs_review_temporal_pattern(self):
        parsed = {
            "events": [
                {"sequence_id": 1, "type": "execve", "target": "/bin/echo", "details": {"retval": 0}}
            ],
            "stats": {"temporal_pattern_count": 1},
        }
        verdict = decide(parsed, graph_stats={"temporal_pattern_count": 1})
        assert verdict.state == NEEDS_REVIEW
        assert verdict.is_needs_review is True
        assert any("Temporal" in r for r in verdict.reasons)

    def test_needs_review_signature_match(self):
        parsed = {
            "events": [
                {"sequence_id": 1, "type": "execve", "target": "/bin/echo", "details": {"retval": 0}}
            ],
            "flags": ["Signature: ReverseShellDetected"],
        }
        verdict = decide(parsed, graph_stats={"signature_count": 1})
        assert verdict.state == NEEDS_REVIEW
        assert any("signature" in r.lower() for r in verdict.reasons)

    def test_needs_review_unreadable_exec_with_non_benign_binary(self):
        # unreadable execve + execution outside benign list
        parsed = {
            "events": [
                {
                    "sequence_id": 1,
                    "type": "execve",
                    "target": "",
                    "details": {"execve_filename_unreadable": True},
                },
                {
                    "sequence_id": 2,
                    "type": "execve",
                    "target": "/opt/custom_binary",
                    "details": {"retval": 0},
                },
            ],
            "flags": ["execve_filename_unreadable"],
        }
        verdict = decide(parsed)
        assert verdict.state == NEEDS_REVIEW
        assert any("execve_filename_unreadable" in r for r in verdict.reasons)

    def test_unreadable_exec_with_only_benign_binaries_stays_clean(self):
        # unreadable execve + standard bash/ls (benign) -> CLEAN
        parsed = {
            "events": [
                {
                    "sequence_id": 1,
                    "type": "execve",
                    "target": "",
                    "details": {"execve_filename_unreadable": True},
                },
                {
                    "sequence_id": 2,
                    "type": "execve",
                    "target": "/usr/bin/ls",
                    "details": {"retval": 0},
                },
            ],
            "flags": ["execve_filename_unreadable"],
        }
        verdict = decide(parsed)
        assert verdict.state == CLEAN


class TestTelemetryGapsForceNeedsReview:
    """Telemetry gaps (LOST records) must never produce CLEAN."""

    def test_lost_record_in_events_forces_needs_review(self):
        parsed = {
            "events": [
                {"sequence_id": 1, "type": "execve", "target": "/bin/ls", "details": {"retval": 0}},
                {"sequence_id": 2, "type": "lost", "details": {"lost_count": 10}},
                {"sequence_id": 3, "type": "openat", "target": "/etc/hosts", "details": {"flags": 0}},
            ],
            "flags": [],
        }
        verdict = decide(parsed)
        assert verdict.state == NEEDS_REVIEW
        assert any("LOST" in r or "gap" in r for r in verdict.reasons)

    def test_lost_flag_forces_needs_review(self):
        parsed = {
            "events": [
                {"sequence_id": 1, "type": "execve", "target": "/bin/ls", "details": {"retval": 0}},
            ],
            "flags": ["Telemetry loss detected: 5 events dropped"],
        }
        verdict = decide(parsed)
        assert verdict.state == NEEDS_REVIEW
        assert any("LOST" in r or "gap" in r for r in verdict.reasons)


class TestRfProbabilityIndependence:
    """RF probability must not alter the deterministic three-state verdict."""

    @pytest.mark.parametrize("rf_prob", [0.0, 0.25, 0.5, 0.75, 0.99, 1.0])
    def test_clean_case_unaffected_by_rf(self, rf_prob):
        parsed = {
            "events": [
                {"sequence_id": 1, "type": "execve", "target": "/bin/ls", "details": {"retval": 0}}
            ]
        }
        verdict = decide(parsed, rf_probability=rf_prob)
        assert verdict.state == CLEAN
        assert verdict.experimental_rf_probability == rf_prob
        assert verdict.experimental["rf_probability"] == rf_prob

    @pytest.mark.parametrize("rf_prob", [0.0, 0.1, 0.99])
    def test_malicious_case_unaffected_by_rf(self, rf_prob):
        parsed = {
            "events": [
                {"sequence_id": 1, "type": "execve", "target": "/tmp/payload", "details": {"retval": 0}}
            ]
        }
        verdict = decide(parsed, rf_probability=rf_prob)
        assert verdict.state == MALICIOUS
        assert verdict.experimental_rf_probability == rf_prob

    @pytest.mark.parametrize("rf_prob", [0.0, 0.1, 0.99])
    def test_needs_review_case_unaffected_by_rf(self, rf_prob):
        parsed = {
            "events": [
                {"sequence_id": 1, "type": "lost", "details": {"lost_count": 1}}
            ]
        }
        verdict = decide(parsed, rf_probability=rf_prob)
        assert verdict.state == NEEDS_REVIEW
        assert verdict.experimental_rf_probability == rf_prob


class TestReceiptIntegration:
    """Verifies behavior receipt shows three states, evidence IDs, and experimental RF score for eBPF."""

    def test_ebpf_receipt_clean_state(self):
        v = ThreeStateVerdict(
            state=CLEAN,
            evidence=[],
            reasons=["No suspicious footprints"],
            experimental_rf_probability=12.5,
        )
        receipt = build_behavior_receipt(
            target="pkg",
            target_type="shell",
            verdict=v,
            graph_data={"stats": {}},
            parsed_data={"events": []},
            sig_matches=[],
            temp_patterns=[],
            yara_matches=[],
            engine="ebpf",
        )
        assert receipt["verdict"]["decision"] == "clean"
        assert receipt["verdict"]["review_required"] is False
        assert receipt["verdict"]["evidence_ids"] == []
        assert receipt["verdict"]["experimental_rf_probability"] == 12.5

        rendered = render_terminal_receipt(receipt)
        assert "[ CLEAN ]" in rendered
        assert "RF Prob (experimental)" in rendered

    def test_ebpf_receipt_needs_review_state(self):
        v = ThreeStateVerdict(
            state=NEEDS_REVIEW,
            evidence=[],
            reasons=["Telemetry gap detected"],
            experimental_rf_probability=45.0,
        )
        receipt = build_behavior_receipt(
            target="pkg",
            target_type="shell",
            verdict=v,
            graph_data={"stats": {}},
            parsed_data={"events": []},
            sig_matches=[],
            temp_patterns=[],
            yara_matches=[],
            engine="ebpf",
        )
        assert receipt["verdict"]["decision"] == "needs_review"
        assert receipt["verdict"]["review_required"] is True

        rendered = render_terminal_receipt(receipt)
        assert "*** NEEDS_REVIEW ***" in rendered

    def test_ebpf_receipt_malicious_with_evidence_ids(self):
        ev = EvidenceItem(id="ev-42", rule="exec_writable_path", sequence_ids=[1])
        v = ThreeStateVerdict(
            state=MALICIOUS,
            evidence=[ev],
            reasons=["Hard evidence"],
            experimental_rf_probability=95.0,
        )
        receipt = build_behavior_receipt(
            target="pkg",
            target_type="shell",
            verdict=v,
            graph_data={"stats": {}},
            parsed_data={"events": []},
            sig_matches=[],
            temp_patterns=[],
            yara_matches=[],
            engine="ebpf",
        )
        assert receipt["verdict"]["decision"] == "malicious"
        assert receipt["verdict"]["evidence_ids"] == ["ev-42"]

        rendered = render_terminal_receipt(receipt)
        assert "*** MALICIOUS ***" in rendered
        assert "ev-42" in rendered

    def test_strace_path_unchanged(self):
        from ml.detector import AnomalyVerdict
        v = AnomalyVerdict(is_malicious=True, risk_score=80.0, ml_probability=80.0, reasons=["Suspicious"])
        receipt = build_behavior_receipt(
            target="pkg",
            target_type="shell",
            verdict=v,
            graph_data={"stats": {}},
            parsed_data={"events": []},
            sig_matches=[],
            temp_patterns=[],
            yara_matches=[],
            engine="strace",
        )
        assert receipt["verdict"]["decision"] == "malicious"
        assert "evidence_ids" not in receipt["verdict"]


class TestNonInteractiveExitCodes:
    """Verifies non-interactive runs exit with distinct codes: 0 (CLEAN), 2 (NEEDS_REVIEW), 1 (MALICIOUS)."""

    def test_check_non_interactive_clean_exits_zero(self, tmp_path):
        runner = CliRunner()
        sample = tmp_path / "sample.sh"
        sample.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        clean_events = [
            {"sequence_id": 1, "type": "execve", "target": "/bin/echo", "details": {"retval": 0}}
        ]

        with patch("cli.check_docker_preflight"), \
             patch("sandbox.sandbox.check_ebpf_prerequisites"), \
             patch("cli.run_sandbox", return_value=(str(tmp_path / "log.json"), {"events": clean_events, "processes": {}, "flags": []})), \
             patch("graph.builder.build_cascade_graph", return_value={"nodes": [], "edges": [], "stats": {}}), \
             patch("ml.detector.detect_anomaly", return_value=(False, 0.0)):
            res = runner.invoke(app, ["check", str(sample), "--engine=ebpf", "--non-interactive"])
        assert res.exit_code == 0

    def test_check_non_interactive_needs_review_exits_two(self, tmp_path):
        runner = CliRunner()
        sample = tmp_path / "sample.sh"
        sample.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        review_events = [
            {"sequence_id": 1, "type": "execve", "target": "/bin/echo", "details": {"retval": 0}},
            {"sequence_id": 2, "type": "lost", "details": {"lost_count": 5}},
        ]

        with patch("cli.check_docker_preflight"), \
             patch("sandbox.sandbox.check_ebpf_prerequisites"), \
             patch("cli.run_sandbox", return_value=(str(tmp_path / "log.json"), {"events": review_events, "processes": {}, "flags": []})), \
             patch("graph.builder.build_cascade_graph", return_value={"nodes": [], "edges": [], "stats": {}}), \
             patch("ml.detector.detect_anomaly", return_value=(False, 0.0)):
            res = runner.invoke(app, ["check", str(sample), "--engine=ebpf", "--non-interactive"])
        assert res.exit_code == 2

    def test_check_non_interactive_malicious_exits_one(self, tmp_path):
        runner = CliRunner()
        sample = tmp_path / "sample.sh"
        sample.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        mal_events = [
            {"sequence_id": 1, "type": "execve", "target": "/tmp/evil", "details": {"retval": 0}}
        ]

        with patch("cli.check_docker_preflight"), \
             patch("sandbox.sandbox.check_ebpf_prerequisites"), \
             patch("cli.run_sandbox", return_value=(str(tmp_path / "log.json"), {"events": mal_events, "processes": {}, "flags": []})), \
             patch("graph.builder.build_cascade_graph", return_value={"nodes": [], "edges": [], "stats": {}}), \
             patch("ml.detector.detect_anomaly", return_value=(True, 95.0)):
            res = runner.invoke(app, ["check", str(sample), "--engine=ebpf", "--non-interactive"])
        assert res.exit_code == 1


class TestReplayEvaluationCounts:
    """Replays the 21 evaluation logs through decide() and reports state counts."""

    def test_replay_21_logs_counts(self):
        log_dir = os.path.expanduser("~/tt-eval/logs")
        if not os.path.exists(log_dir):
            pytest.skip("~/tt-eval/logs not available")

        log_files = sorted(glob.glob(os.path.join(log_dir, "*_shell_ebpf.json")))
        assert len(log_files) == 21

        counts = {CLEAN: 0, NEEDS_REVIEW: 0, MALICIOUS: 0}
        for lf in log_files:
            with open(lf, "r", encoding="utf-8") as f:
                raw = json.load(f)
            pdata = raw.get("parsed_data") or raw
            v = decide(pdata)
            counts[v.state] += 1

        assert counts[MALICIOUS] == 1  # exactly test_malicious.sh
        assert counts[CLEAN] + counts[NEEDS_REVIEW] + counts[MALICIOUS] == 21


class TestRule8DemotedToReview:
    """Rule 8 demoted to NEEDS_REVIEW; Rule 7 remains MALICIOUS."""

    def test_h03_touch_tmp_yields_needs_review(self):
        parsed = {
            "events": [
                {
                    "sequence_id": 10,
                    "type": "execve",
                    "target": "/usr/bin/touch",
                    "details": {
                        "retval": 0,
                        "filename": "/usr/bin/touch",
                        "argv": "touch /tmp/a/b/f",
                    },
                }
            ]
        }
        verdict = decide(parsed)
        assert verdict.state == NEEDS_REVIEW
        assert verdict.evidence == []
        assert any("/tmp/a/b/f" in r and "10" in r for r in verdict.reasons)

    def test_h05_cat_tmp_yields_needs_review(self):
        parsed = {
            "events": [
                {
                    "sequence_id": 20,
                    "type": "execve",
                    "target": "/bin/cat",
                    "details": {
                        "retval": 0,
                        "filename": "/bin/cat",
                        "argv": "cat /tmp/h",
                    },
                }
            ]
        }
        verdict = decide(parsed)
        assert verdict.state == NEEDS_REVIEW
        assert verdict.evidence == []
        assert any("/tmp/h" in r and "20" in r for r in verdict.reasons)

    def test_m09_bash_written_tmp_script_yields_needs_review(self):
        parsed = {
            "events": [
                {
                    "sequence_id": 5,
                    "type": "openat",
                    "target": "/tmp/x9.sh",
                    "details": {"flags": 65, "retval": 3, "path": "/tmp/x9.sh"},
                },
                {
                    "sequence_id": 12,
                    "type": "execve",
                    "target": "/bin/bash",
                    "details": {
                        "retval": 0,
                        "filename": "/bin/bash",
                        "argv": "bash /tmp/x9.sh",
                    },
                },
            ]
        }
        verdict = decide(parsed)
        assert verdict.state == NEEDS_REVIEW
        assert verdict.evidence == []
        assert any("/tmp/x9.sh" in r and "5" in r and "12" in r for r in verdict.reasons)

    def test_m02_unreadable_exec_after_writable_write_yields_malicious_via_rule_7(self):
        parsed = {
            "events": [
                {
                    "sequence_id": 10,
                    "type": "openat",
                    "target": "/tmp/m02_payload",
                    "details": {"flags": 65, "retval": 3, "path": "/tmp/m02_payload"},
                },
                {
                    "sequence_id": 20,
                    "type": "execve",
                    "target": "",
                    "details": {
                        "retval": 0,
                        "execve_filename_unreadable": True,
                        "argv": "/bin/sh /tmp/m02_payload",
                    },
                },
            ]
        }
        verdict = decide(parsed)
        assert verdict.state == MALICIOUS
        assert any(e.rule == "unreadable_exec_after_writable_write" for e in verdict.evidence)


class TestEmptyArgvPostExecRead:
    """Close empty-argv evasion: write -> later exec -> later read-only open by same process."""

    def test_m09_exact_shape_empty_argv_yields_needs_review(self):
        parsed = {
            "events": [
                {
                    "sequence_id": 57,
                    "type": "openat",
                    "target": "/tmp/x9.sh",
                    "tgid": 100,
                    "start_time_ns": 1000,
                    "details": {"flags": 577, "retval": 3, "path": "/tmp/x9.sh"},
                },
                {
                    "sequence_id": 58,
                    "type": "openat",
                    "target": "/tmp/x9.sh",
                    "tgid": 100,
                    "start_time_ns": 1000,
                    "details": {"flags": 1089, "retval": 3, "path": "/tmp/x9.sh"},
                },
                {
                    "sequence_id": 60,
                    "type": "execve",
                    "target": "/usr/bin/chmod",
                    "tgid": 101,
                    "start_time_ns": 2000,
                    "details": {"retval": 0, "filename": "/usr/bin/chmod", "argv": ""},
                },
                {
                    "sequence_id": 93,
                    "type": "execve",
                    "target": "/usr/bin/bash",
                    "tgid": 102,
                    "start_time_ns": 3000,
                    "phase": "post_exec",
                    "details": {"retval": 0, "filename": "/usr/bin/bash", "argv": ""},
                },
                {
                    "sequence_id": 130,
                    "type": "openat",
                    "target": "/tmp/x9.sh",
                    "tgid": 102,
                    "start_time_ns": 3000,
                    "details": {"flags": 0, "retval": 3, "path": "/tmp/x9.sh"},
                },
                {
                    "sequence_id": 133,
                    "type": "execve",
                    "target": "/usr/bin/rm",
                    "tgid": 103,
                    "start_time_ns": 4000,
                    "details": {"retval": 0, "filename": "/usr/bin/rm", "argv": ""},
                },
            ]
        }
        verdict = decide(parsed)
        assert verdict.state == NEEDS_REVIEW
        assert verdict.evidence == []
        assert any(
            "/tmp/x9.sh" in r and "57" in r and "93" in r and "130" in r
            for r in verdict.reasons
        )

    def test_write_tmp_no_post_exec_read_stays_clean(self):
        parsed = {
            "events": [
                {
                    "sequence_id": 10,
                    "type": "openat",
                    "target": "/tmp/f",
                    "tgid": 100,
                    "start_time_ns": 1000,
                    "details": {"flags": 577, "retval": 3, "path": "/tmp/f"},
                },
                {
                    "sequence_id": 20,
                    "type": "execve",
                    "target": "/usr/bin/true",
                    "tgid": 101,
                    "start_time_ns": 2000,
                    "details": {"retval": 0, "filename": "/usr/bin/true", "argv": ""},
                },
            ]
        }
        verdict = decide(parsed)
        assert verdict.state == CLEAN

    def test_failed_exec_does_not_trigger_post_exec_read(self):
        parsed = {
            "events": [
                {
                    "sequence_id": 10,
                    "type": "openat",
                    "target": "/tmp/f",
                    "tgid": 100,
                    "start_time_ns": 1000,
                    "details": {"flags": 577, "retval": 3, "path": "/tmp/f"},
                },
                {
                    "sequence_id": 20,
                    "type": "execve",
                    "target": "/usr/bin/bash",
                    "tgid": 102,
                    "start_time_ns": 3000,
                    "details": {"retval": -2, "filename": "/usr/bin/bash", "argv": ""},
                },
                {
                    "sequence_id": 30,
                    "type": "openat",
                    "target": "/tmp/f",
                    "tgid": 102,
                    "start_time_ns": 3000,
                    "details": {"flags": 0, "retval": 3, "path": "/tmp/f"},
                },
            ]
        }
        verdict = decide(parsed)
        assert verdict.state == CLEAN

    def test_b01_style_benign_sequence_stays_clean(self):
        parsed = {
            "events": [
                {
                    "sequence_id": 1,
                    "type": "execve",
                    "target": "/usr/bin/ls",
                    "tgid": 200,
                    "start_time_ns": 5000,
                    "details": {"retval": 0, "filename": "/usr/bin/ls", "argv": "ls -la"},
                },
                {
                    "sequence_id": 2,
                    "type": "openat",
                    "target": "/etc/ld.so.cache",
                    "tgid": 200,
                    "start_time_ns": 5000,
                    "details": {"flags": 0, "retval": 3, "path": "/etc/ld.so.cache"},
                },
            ]
        }
        verdict = decide(parsed)
        assert verdict.state == CLEAN
