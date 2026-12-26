"""Regression tests for bugs caught by scripts/smoke_traverse.py."""

from pathlib import Path

from typer.testing import CliRunner

import cli
from monitor.parser import parse_strace_log
from monitor.verdict import CLEAN, MALICIOUS, NEEDS_REVIEW, decide


def _parse_text(tmp_path: Path, text: str) -> dict:
    log_path = tmp_path / "sample_strace.log"
    log_path.write_text(text, encoding="utf-8")
    return parse_strace_log(str(log_path))


def test_root_pid_bashrc_write_is_detected_as_malicious(tmp_path: Path):
    log = (
        '11    18:01:10 execve("/usr/bin/bash", ["bash", "-c", "bash /work/m06.sh"], 0x1 /* 10 vars */) = 0\n'
        '11    18:01:10 openat(AT_FDCWD</sandbox>, "/root/.bashrc", O_WRONLY|O_CREAT|O_APPEND, 0666) = 3</root/.bashrc>\n'
    )
    parsed = _parse_text(tmp_path, log)
    verdict = decide(parsed)
    assert verdict.state == MALICIOUS
    assert any(e.rule == "write_persistence" for e in verdict.evidence)


def test_root_pid_cron_write_attempt_is_detected_as_malicious(tmp_path: Path):
    log = (
        '11    18:01:12 execve("/usr/bin/bash", ["bash", "-c", "bash /work/m07.sh"], 0x1 /* 10 vars */) = 0\n'
        '11    18:01:12 openat(AT_FDCWD</sandbox>, "/etc/cron.d/tracetree_sim", O_WRONLY|O_CREAT|O_TRUNC, 0666) = -1 ENOENT (No such file or directory)\n'
    )
    parsed = _parse_text(tmp_path, log)
    verdict = decide(parsed)
    assert verdict.state == MALICIOUS
    assert any(e.rule == "write_persistence" for e in verdict.evidence)


def test_root_pid_credential_read_is_detected_as_malicious(tmp_path: Path):
    log = (
        '12    18:01:22 execve("/usr/local/bin/python3", ["python3", "setup.py", "install"], 0x1 /* 10 vars */) = 0\n'
        '12    18:01:25 openat(AT_FDCWD</tmp/mpkg>, "/root/.aws/credentials", O_RDONLY|O_CLOEXEC) = 3</root/.aws/credentials>\n'
        '12    18:01:25 fstat(3</root/.aws/credentials>, {st_mode=S_IFREG|0644, st_size=76, ...}) = 0\n'
        '12    18:01:25 close(3</root/.aws/credentials>) = 0\n'
    )
    parsed = _parse_text(tmp_path, log)
    verdict = decide(parsed)
    assert verdict.state == MALICIOUS
    assert any(e.rule == "open_credentials" for e in verdict.evidence)


def test_execve_argv_triggers_needs_review_for_dropped_script(tmp_path: Path):
    log = (
        '10    18:01:17 execve("/usr/bin/bash", ["bash", "-c", "bash /work/m09.sh"], 0x1 /* 10 vars */) = 0\n'
        '11    18:01:17 openat(AT_FDCWD</sandbox>, "/tmp/x9.sh", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3</tmp/x9.sh>\n'
        '12    18:01:17 execve("/usr/bin/bash", ["bash", "/tmp/x9.sh"], 0x1 /* 10 vars */) = 0\n'
    )
    parsed = _parse_text(tmp_path, log)
    exec_events = [e for e in parsed["events"] if e["type"] == "execve"]
    assert any(e.get("details", {}).get("argv") == "bash /tmp/x9.sh" for e in exec_events)
    verdict = decide(parsed)
    assert verdict.state == NEEDS_REVIEW


def test_root_pid_benign_read_stays_clean(tmp_path: Path):
    log = (
        '10    18:00:00 execve("/usr/local/bin/python3", ["python3", "-m", "pip", "install", "six"], 0x1 /* 10 vars */) = 0\n'
        '10    18:00:01 openat(AT_FDCWD</sandbox>, "/usr/lib/python3.11/os.py", O_RDONLY|O_CLOEXEC) = 3</usr/lib/python3.11/os.py>\n'
    )
    parsed = _parse_text(tmp_path, log)
    verdict = decide(parsed)
    assert verdict.state == CLEAN


def test_cli_check_rejects_local_python_file_instead_of_clean(tmp_path: Path, monkeypatch):
    py_file = tmp_path / "setup.py"
    py_file.write_text("print('hi')\n", encoding="utf-8")

    called = {"sandbox": False}

    def _should_not_run(*args, **kwargs):
        called["sandbox"] = True
        return ""

    monkeypatch.setattr(cli, "run_sandbox", _should_not_run)
    monkeypatch.setattr(cli, "check_docker_preflight", lambda: None)

    runner = CliRunner()
    result = runner.invoke(cli.app, ["check", str(py_file)])
    assert result.exit_code == 1
    assert called["sandbox"] is False
    assert "does not execute directly" in result.output


def test_unpacked_temp_dotenv_and_id_ecdsa_do_not_false_positive(tmp_path: Path):
    """Exclusive creation (O_WRONLY|O_CREAT|O_EXCL, retval>=0) of /tmp test fixtures must not fire open_credentials."""
    log = (
        '20    18:01:10 openat(AT_FDCWD, "/tmp/pip-install-abc/flask-3.1.3/tests/test_apps/.env", O_WRONLY|O_CREAT|O_EXCL, 0644) = 3\n'
        '20    18:01:10 openat(AT_FDCWD, "/tmp/pip-install-abc/flask-3.1.3/tests/test_apps/.env", O_RDONLY|O_CLOEXEC) = 3\n'
        '20    18:01:11 openat(AT_FDCWD, "/tmp/tt_work/pygments-2.21.1/tests/examplefiles/asc/id_ecdsa", O_WRONLY|O_CREAT|O_EXCL, 0644) = 4\n'
        '20    18:01:11 openat(AT_FDCWD, "/tmp/tt_work/pygments-2.21.1/tests/examplefiles/asc/id_ecdsa", O_RDONLY|O_CLOEXEC) = 4\n'
        '20    18:01:12 openat(AT_FDCWD, "/tmp/pip-install-xyz/environs-15.3.1/tests/.env", O_WRONLY|O_CREAT|O_EXCL, 0644) = 5\n'
        '20    18:01:12 openat(AT_FDCWD, "/tmp/pip-install-xyz/environs-15.3.1/tests/.env", O_RDONLY|O_CLOEXEC) = 5\n'
    )
    parsed = _parse_text(tmp_path, log)
    verdict = decide(parsed)
    assert not any(e.rule == "open_credentials" for e in verdict.evidence)


def test_real_credential_reads_and_rdwr_still_fire_after_temp_unpack(tmp_path: Path):
    """Recall guard: real credential reads and O_RDWR opens must still fire open_credentials."""
    # Pre-existing /tmp secret read (not created in this run)
    p1 = _parse_text(tmp_path, '20 18:00:00 openat(AT_FDCWD, "/tmp/victim/.env", O_RDONLY|O_CLOEXEC) = 3\n')
    assert any(e.rule == "open_credentials" for e in decide(p1).evidence)

    # Reading /root/.env even after unpacking a package's own /tmp/.../.env
    p2 = _parse_text(
        tmp_path,
        '20 18:00:00 openat(AT_FDCWD, "/tmp/pip-install-abc/pkg/tests/.env", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3\n'
        '20 18:00:01 openat(AT_FDCWD, "/root/.env", O_RDONLY|O_CLOEXEC) = 4\n',
    )
    assert any(e.rule == "open_credentials" for e in decide(p2).evidence)

    # O_RDWR|O_CREAT on /tmp secret must still fire
    p3 = _parse_text(tmp_path, '20 18:00:00 openat(AT_FDCWD, "/tmp/victim/.env", O_RDWR|O_CREAT, 0600) = 3\n')
    assert any(e.rule == "open_credentials" for e in decide(p3).evidence)

    # System credential path with O_WRONLY|O_CREAT must still fire
    p4 = _parse_text(tmp_path, '20 18:00:00 openat(AT_FDCWD, "/etc/sudoers", O_WRONLY|O_CREAT|O_TRUNC, 0440) = 3\n')
    assert any(e.rule == "open_credentials" for e in decide(p4).evidence)


def test_local_dns_classified_as_dns_lookup_not_lateral_movement():
    from monitor.parser import _classify_destination

    local_dns = _classify_destination("192.168.65.7", "53")
    assert local_dns["category"] == "dns_lookup"
    assert "lateral movement" not in " ".join(local_dns["notes"]).lower()

    loopback_dns = _classify_destination("127.0.0.11", "53")
    assert loopback_dns["category"] == "dns_lookup"

    # Hardcoded public DNS resolver bypass must remain suspicious
    public_dns = _classify_destination("1.1.1.1", "53")
    assert public_dns["category"] == "suspicious"

    # Non-DNS private IP lateral movement stays suspicious
    private_ssh = _classify_destination("192.168.1.50", "22")
    assert private_ssh["category"] == "suspicious"


def test_fake_retval_in_execve_argv_does_not_suppress_evidence(tmp_path: Path):
    """Quoted ') = -1' inside argv must not hide a successful execve from writable path."""
    log = '11    18:01:10 execve("/tmp/payload", ["payload", ") = -1"], 0x1 /* 10 vars */) = 0\n'
    parsed = _parse_text(tmp_path, log)
    exec_evts = [e for e in parsed["events"] if e["type"] == "execve"]
    assert exec_evts and exec_evts[0]["details"]["retval"] == 0
    verdict = decide(parsed)
    assert verdict.state == MALICIOUS
    assert any(e.rule == "exec_writable_path" for e in verdict.evidence)


def test_root_pid_stdout_write_does_not_false_positive_as_persistence(tmp_path: Path):
    """write(1, '/etc/cron.d/example', 19) is stdout data, not a persistence file write."""
    log = (
        '10    18:01:10 execve("/usr/local/bin/python3", ["python3", "app.py"], 0x1 /* 2 vars */) = 0\n'
        '10    18:01:11 write(1, "/etc/cron.d/example", 19) = 19\n'
    )
    parsed = _parse_text(tmp_path, log)
    verdict = decide(parsed)
    assert verdict.state == CLEAN
    assert not any(e.rule == "write_persistence" for e in verdict.evidence)


def test_root_pid_annotated_persistence_write_still_fires(tmp_path: Path):
    """write(3</etc/cron.d/evil>, ...) must still trigger write_persistence."""
    log = (
        '10    18:01:10 execve("/usr/local/bin/python3", ["python3", "app.py"], 0x1 /* 2 vars */) = 0\n'
        '10    18:01:11 write(3</etc/cron.d/evil>, "* * * * * root id\\n", 18) = 18\n'
    )
    parsed = _parse_text(tmp_path, log)
    verdict = decide(parsed)
    assert verdict.state == MALICIOUS
    assert any(e.rule == "write_persistence" for e in verdict.evidence)


def test_rule3_failed_non_excl_and_unlinked_temp_create_do_not_exempt(tmp_path: Path):
    """Failed create, non-O_EXCL open, or unlinked file must not suppress open_credentials."""
    # Failed O_EXCL create (-1 EEXIST) followed by read of existing secret
    p_failed = _parse_text(
        tmp_path,
        '20 18:00:00 openat(AT_FDCWD, "/tmp/victim/.env", O_WRONLY|O_CREAT|O_EXCL, 0600) = -1 EEXIST (File exists)\n'
        '20 18:00:01 openat(AT_FDCWD, "/tmp/victim/.env", O_RDONLY|O_CLOEXEC) = 3\n',
    )
    assert any(e.rule == "open_credentials" for e in decide(p_failed).evidence)

    # Non-exclusive O_WRONLY|O_CREAT|O_TRUNC followed by read
    p_no_excl = _parse_text(
        tmp_path,
        '20 18:00:00 openat(AT_FDCWD, "/tmp/victim/.env", O_WRONLY|O_CREAT|O_TRUNC, 0600) = 3\n'
        '20 18:00:01 openat(AT_FDCWD, "/tmp/victim/.env", O_RDONLY|O_CLOEXEC) = 4\n',
    )
    assert any(e.rule == "open_credentials" for e in decide(p_no_excl).evidence)

    # Exclusive create revoked by unlink before subsequent read
    p_unlinked = _parse_text(
        tmp_path,
        '20 18:00:00 openat(AT_FDCWD, "/tmp/victim/.env", O_WRONLY|O_CREAT|O_EXCL, 0600) = 3\n'
        '20 18:00:01 unlinkat(AT_FDCWD, "/tmp/victim/.env", 0) = 0\n'
        '20 18:00:02 openat(AT_FDCWD, "/tmp/victim/.env", O_RDONLY|O_CLOEXEC) = 4\n',
    )
    assert any(e.rule == "open_credentials" for e in decide(p_unlinked).evidence)


def test_install_hook_refreshes_already_installed_shell_hook(tmp_path: Path, monkeypatch):
    """twig install-hook must overwrite stale installed shell_hook.sh even when already registered."""
    from hooks import install_hook as ih

    fake_home = tmp_path / "home"
    fake_home.mkdir()
    rc = fake_home / ".zshrc"
    rc.write_text(f"{ih.MARKER_BEGIN}\nsource old\n{ih.MARKER_END}\n", encoding="utf-8")

    installed_dir = fake_home / ".local" / "share" / "tracetree" / "hooks"
    installed_dir.mkdir(parents=True)
    installed_hook = installed_dir / ih.HOOK_FILE
    installed_hook.write_text("cascade-watch old\n", encoding="utf-8")

    monkeypatch.setattr(ih.Path, "home", lambda: fake_home)
    monkeypatch.setattr(ih, "_detect_shell_rc", lambda: ("zsh", rc))
    monkeypatch.setattr(ih, "install_pre_commit_hook", lambda: True)

    assert ih.install_hook(yes=True) is True
    updated = installed_hook.read_text(encoding="utf-8")
    assert "twig watch" in updated
    assert "cascade-watch" not in updated
