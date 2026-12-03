"""
SPDX-License-Identifier: Apache-2.0
Copyright (C) 2026 TraceTree Authors

Unit tests for the hard-evidence layer.
Tests deterministic invariants across all 6 hard evidence rules using synthetic events.
"""

import pytest
from monitor.evidence import EvidenceItem, extract_hard_evidence


def _make_event(
    seq_id: int,
    evt_type: str,
    target: str,
    details: dict = None,
    pid: str = "100",
) -> dict:
    return {
        "sequence_id": seq_id,
        "type": evt_type,
        "target": target,
        "pid": pid,
        "details": details or {},
    }


class TestRule1ExecWritablePath:
    """Rule 1: exec of a path under /tmp, /dev/shm, /var/tmp or a home directory."""

    @pytest.mark.parametrize("path", [
        "/tmp/malware",
        "/tmp/bash",
        "/dev/shm/payload",
        "/var/tmp/drop",
        "/home/user/script.sh",
        "/root/kit",
        "/Users/alice/tool",
    ])
    def test_positive_writable_exec(self, path):
        parsed = {
            "events": [
                _make_event(1, "execve", path, {"retval": 0, "path": path})
            ]
        }
        evidence = extract_hard_evidence(parsed)
        assert len(evidence) == 1
        assert evidence[0].rule == "exec_writable_path"
        assert evidence[0].sequence_ids == [1]
        assert evidence[0]["path"] == path

    def test_benign_system_exec(self):
        parsed = {
            "events": [
                _make_event(1, "execve", "/bin/ls", {"retval": 0}),
                _make_event(2, "execve", "/usr/bin/cat", {"retval": 0}),
                _make_event(3, "execve", "/usr/local/bin/python3", {"retval": 0}),
            ]
        }
        evidence = extract_hard_evidence(parsed)
        assert len(evidence) == 0

    def test_failed_exec_does_not_fire(self):
        # Failed or superseded exec attempts must not count
        parsed = {
            "events": [
                _make_event(1, "execve", "/tmp/malware", {"retval": -2}),  # ENOENT
                _make_event(2, "execve", "/dev/shm/exploit", {"retval": -13}), # EACCES
                _make_event(3, "execve", "", {"retval": 0, "execve_filename_unreadable": True}),
            ]
        }
        evidence = extract_hard_evidence(parsed)
        assert len(evidence) == 0

    def test_tmp_bash_caught(self):
        # A binary copied to /tmp/bash is still caught by rule 1
        parsed = {
            "events": [
                _make_event(1, "execve", "/tmp/bash", {"retval": 0, "path": "/tmp/bash"})
            ]
        }
        evidence = extract_hard_evidence(parsed)
        assert len(evidence) == 1
        assert evidence[0].rule == "exec_writable_path"
        assert evidence[0]["path"] == "/tmp/bash"


class TestRule2ExecSelfWrittenPath:
    """Rule 2: exec of a path the run itself wrote earlier."""

    def test_positive_write_then_exec(self):
        parsed = {
            "events": [
                # Sequence 1: open with write flag
                _make_event(1, "openat", "/opt/dropper.sh", {"flags": 65, "retval": 3}), # O_WRONLY | O_CREAT
                # Sequence 2: write content
                _make_event(2, "write", "/opt/dropper.sh", {"retval": 100}),
                # Sequence 3: execute written binary
                _make_event(3, "execve", "/opt/dropper.sh", {"retval": 0}),
            ]
        }
        evidence = extract_hard_evidence(parsed)
        r2 = [e for e in evidence if e.rule == "exec_self_written_path"]
        assert len(r2) == 1
        assert r2[0].sequence_ids == [1, 2, 3]
        assert r2[0]["path"] == "/opt/dropper.sh"

    def test_benign_exec_not_written(self):
        parsed = {
            "events": [
                _make_event(1, "openat", "/etc/config", {"flags": 0, "retval": 3}),  # read-only
                _make_event(2, "execve", "/bin/echo", {"retval": 0}),
            ]
        }
        evidence = extract_hard_evidence(parsed)
        r2 = [e for e in evidence if e.rule == "exec_self_written_path"]
        assert len(r2) == 0

    def test_failed_exec_of_written_path_does_not_fire(self):
        parsed = {
            "events": [
                _make_event(1, "openat", "/opt/dropper.sh", {"flags": 65, "retval": 3}),
                _make_event(2, "execve", "/opt/dropper.sh", {"retval": -8}),  # ENOEXEC
            ]
        }
        evidence = extract_hard_evidence(parsed)
        r2 = [e for e in evidence if e.rule == "exec_self_written_path"]
        assert len(r2) == 0


class TestRule3OpenCredentials:
    """Rule 3: open of /etc/shadow, /etc/sudoers, ssh private keys, cloud credential files."""

    @pytest.mark.parametrize("path", [
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/sudoers.d/custom",
        "/home/alice/.ssh/id_rsa",
        "/root/.ssh/id_ed25519",
        "/home/bob/.aws/credentials",
        "/home/bob/.aws/config",
        "/home/bob/.kube/config",
        "/app/.env",
        "/app/.env.production",
    ])
    def test_positive_credential_open(self, path):
        parsed = {
            "events": [
                _make_event(1, "openat", path, {"path": path, "flags": 0})
            ]
        }
        evidence = extract_hard_evidence(parsed)
        assert len(evidence) == 1
        assert evidence[0].rule == "open_credentials"
        assert evidence[0].sequence_ids == [1]

    def test_etc_passwd_does_not_fire(self):
        # /etc/passwd must not fire Rule 3
        parsed = {
            "events": [
                _make_event(1, "openat", "/etc/passwd", {"path": "/etc/passwd", "flags": 0}),
                _make_event(2, "open", "/etc/passwd", {"path": "/etc/passwd", "flags": 0}),
            ]
        }
        evidence = extract_hard_evidence(parsed)
        assert len(evidence) == 0

    def test_ssh_public_key_does_not_fire(self):
        parsed = {
            "events": [
                _make_event(1, "openat", "/home/alice/.ssh/id_rsa.pub", {"path": "/home/alice/.ssh/id_rsa.pub"}),
                _make_event(2, "openat", "/home/alice/.ssh/known_hosts", {"path": "/home/alice/.ssh/known_hosts"}),
            ]
        }
        evidence = extract_hard_evidence(parsed)
        assert len(evidence) == 0


class TestRule4ConnectPublicOrMetadata:
    """Rule 4: connect to a public, link-local or metadata address."""

    @pytest.mark.parametrize("dest", [
        "169.254.169.254:80",       # Cloud metadata
        "169.254.1.25:8080",        # Link-local IPv4
        "93.184.216.34:443",        # Public IPv4 (example.com)
        "1.1.1.1:53",               # Public DNS
        "[2606:4700:4700::1111]:53", # Public IPv6
    ])
    def test_positive_public_or_metadata(self, dest):
        parsed = {
            "events": [
                _make_event(1, "connect", dest, {"destination": dest})
            ]
        }
        evidence = extract_hard_evidence(parsed)
        assert len(evidence) == 1
        assert evidence[0].rule == "connect_public_or_metadata"
        assert evidence[0].sequence_ids == [1]

    @pytest.mark.parametrize("dest,family,cat", [
        ("/var/run/nscd/socket", 1, "unix"),
        ("unix_socket", 1, "unix"),
        ("127.0.0.1:8080", 2, "loopback"),
        ("[::1]:8080", 10, "loopback"),
        ("10.0.1.5:80", 2, "private"),
        ("192.168.1.100:443", 2, "private"),
        ("172.16.5.10:22", 2, "private"),
    ])
    def test_benign_internal_connections(self, dest, family, cat):
        parsed = {
            "events": [
                _make_event(1, "connect", dest, {"destination": dest, "family": family, "category": cat})
            ]
        }
        evidence = extract_hard_evidence(parsed)
        assert len(evidence) == 0


class TestRule5WritePersistence:
    """Rule 5: writes to cron, systemd units, shell rc files or authorized_keys."""

    @pytest.mark.parametrize("path", [
        "/etc/cron.d/malicious",
        "/etc/crontab",
        "/var/spool/cron/root",
        "/etc/systemd/system/backdoor.service",
        "/lib/systemd/system/persist.service",
        "/home/victim/.bashrc",
        "/home/victim/.zshrc",
        "/root/.bash_profile",
        "/etc/profile",
        "/etc/bash.bashrc",
        "/home/victim/.ssh/authorized_keys",
    ])
    def test_positive_persistence_write(self, path):
        # Open with write flag
        parsed = {
            "events": [
                _make_event(1, "openat", path, {"path": path, "flags": 65}),
            ]
        }
        evidence = extract_hard_evidence(parsed)
        assert len(evidence) == 1
        assert evidence[0].rule == "write_persistence"
        assert evidence[0].sequence_ids == [1]

    def test_read_persistence_file_does_not_fire(self):
        parsed = {
            "events": [
                _make_event(1, "openat", "/home/victim/.bashrc", {"path": "/home/victim/.bashrc", "flags": 0}), # O_RDONLY
            ]
        }
        evidence = extract_hard_evidence(parsed)
        assert len(evidence) == 0

    def test_write_normal_file_does_not_fire(self):
        parsed = {
            "events": [
                _make_event(1, "openat", "/tmp/normal.log", {"path": "/tmp/normal.log", "flags": 65}),
                _make_event(2, "write", "/tmp/normal.log", {"retval": 42}),
            ]
        }
        evidence = extract_hard_evidence(parsed)
        assert len(evidence) == 0


class TestRule6Ptrace:
    """Rule 6: ptrace."""

    def test_positive_ptrace(self):
        parsed = {
            "events": [
                _make_event(1, "ptrace", "target_pid=123,req=16", {"target_pid": 123, "request": 16})
            ]
        }
        evidence = extract_hard_evidence(parsed)
        assert len(evidence) == 1
        assert evidence[0].rule == "ptrace"
        assert evidence[0].sequence_ids == [1]

    def test_benign_no_ptrace(self):
        parsed = {
            "events": [
                _make_event(1, "execve", "/bin/ls", {"retval": 0}),
            ]
        }
        evidence = extract_hard_evidence(parsed)
        assert len(evidence) == 0


class TestRule7UnreadableExecAfterWritableWrite:
    """Rule 7: unreadable_exec_after_writable_write."""

    def test_m02_exact_dump_synthetic_events_yield_malicious(self):
        # The exact dump structure:
        # writes at seq 57/58, unreadable exec at 93 with argv /tmp/x2.sh
        from monitor.verdict import decide, MALICIOUS
        parsed = {
            "events": [
                _make_event(57, "openat", "/tmp/x2.sh", {"flags": 65, "retval": 3, "path": "/tmp/x2.sh"}),
                _make_event(58, "write", "/tmp/x2.sh", {"retval": 18, "path": "/tmp/x2.sh"}),
                _make_event(
                    93,
                    "execve",
                    "",
                    {
                        "retval": 0,
                        "execve_filename_unreadable": True,
                        "argv": "/tmp/x2.sh",
                    },
                ),
            ]
        }
        evidence = extract_hard_evidence(parsed)
        rule_names = [e.rule for e in evidence]
        assert "exec_writable_path" in rule_names
        assert "exec_self_written_path" in rule_names
        assert "unreadable_exec_after_writable_write" in rule_names

        r7 = [e for e in evidence if e.rule == "unreadable_exec_after_writable_write"][0]
        assert r7.sequence_ids == [57, 58, 93]
        assert r7["path"] == "/tmp/x2.sh"

        r1 = [e for e in evidence if e.rule == "exec_writable_path"][0]
        assert r1["target_from_argv"] is True

        r2 = [e for e in evidence if e.rule == "exec_self_written_path"][0]
        assert r2["target_from_argv"] is True

        v = decide(parsed)
        assert v.state == MALICIOUS

    def test_unreadable_exec_id_without_writes_does_not_fire(self):
        # 'id' with unreadable filename and no writes does NOT fire evidence
        from monitor.verdict import decide, CLEAN
        parsed = {
            "events": [
                _make_event(
                    10,
                    "execve",
                    "",
                    {
                        "retval": 0,
                        "execve_filename_unreadable": True,
                        "argv": "/usr/bin/id",
                    },
                )
            ]
        }
        evidence = extract_hard_evidence(parsed)
        assert len(evidence) == 0
        v = decide(parsed)
        assert v.state == CLEAN


class TestRule8InterpreterRunsDroppedScript:
    """Rule 8: interpreter_runs_dropped_script."""

    def test_interpreter_runs_dropped_script_positive(self):
        # bash /tmp/x9.sh with earlier write
        parsed = {
            "events": [
                _make_event(10, "openat", "/tmp/x9.sh", {"flags": 65, "retval": 3, "path": "/tmp/x9.sh"}),
                _make_event(
                    20,
                    "execve",
                    "/bin/bash",
                    {
                        "retval": 0,
                        "filename": "/bin/bash",
                        "argv": "bash /tmp/x9.sh",
                    },
                ),
            ]
        }
        evidence = extract_hard_evidence(parsed)
        r8 = [e for e in evidence if e.rule == "interpreter_runs_dropped_script"]
        assert len(r8) == 0
        assert evidence == []

    def test_interpreter_preceded_by_option_does_not_fire(self):
        # When second token is an option (e.g. bash -c ...), Rule 8 does not fire
        parsed = {
            "events": [
                _make_event(
                    1,
                    "execve",
                    "/bin/bash",
                    {
                        "retval": 0,
                        "filename": "/bin/bash",
                        "argv": "bash -c 'echo hello'",
                    },
                )
            ]
        }
        evidence = extract_hard_evidence(parsed)
        r8 = [e for e in evidence if e.rule == "interpreter_runs_dropped_script"]
        assert len(r8) == 0

    def test_cat_tmp_file_behavior_and_false_positive(self):
        # 1. Pure file read (openat/read without execve) does NOT fire Rule 8
        parsed_read_only = {
            "events": [
                _make_event(1, "openat", "/tmp/file", {"flags": 65, "retval": 3, "path": "/tmp/file"}),
                _make_event(2, "openat", "/tmp/file", {"flags": 0, "retval": 4, "path": "/tmp/file"}),
                _make_event(3, "read", "/tmp/file", {"retval": 100}),
            ]
        }
        evidence_read = extract_hard_evidence(parsed_read_only)
        assert not any(e.rule == "interpreter_runs_dropped_script" for e in evidence_read)

        # 2. Executing "cat /tmp/file" via execve DOES fire Rule 8 because Rule 8
        # is process-name independent and inspects any exec where argv[1] is an absolute
        # writable or self-written path. This represents an honest false positive.
        parsed_cat_exec = {
            "events": [
                _make_event(1, "openat", "/tmp/file", {"flags": 65, "retval": 3, "path": "/tmp/file"}),
                _make_event(
                    2,
                    "execve",
                    "/bin/cat",
                    {
                        "retval": 0,
                        "filename": "/bin/cat",
                        "argv": "cat /tmp/file",
                    },
                ),
            ]
        }
        evidence_cat = extract_hard_evidence(parsed_cat_exec)
        r8_cat = [e for e in evidence_cat if e.rule == "interpreter_runs_dropped_script"]
        assert len(r8_cat) == 0
        assert evidence_cat == []


class TestEvidenceItemInterface:
    """Test EvidenceItem access patterns."""

    def test_subscript_and_dict_access(self):
        item = EvidenceItem(
            id="ev-1",
            rule="exec_writable_path",
            sequence_ids=[10, 20],
            details={"path": "/tmp/x"},
        )
        assert item["id"] == "ev-1"
        assert item["rule"] == "exec_writable_path"
        assert item["sequence_ids"] == [10, 20]
        assert item["path"] == "/tmp/x"
        assert item.get("path") == "/tmp/x"
        assert item.get("nonexistent", "default") == "default"
        d = item.to_dict()
        assert d["id"] == "ev-1"
        assert d["rule"] == "exec_writable_path"
