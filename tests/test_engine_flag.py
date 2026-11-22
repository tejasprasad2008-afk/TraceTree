"""
Unit and integration tests for --engine=strace|ebpf orchestration.
All Docker and BPF interactions are mocked (no real Docker, no sudo, no BPF).
"""

import os
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch, call
import pytest
from typer.testing import CliRunner

from cli import app
from sandbox.sandbox import (
    check_ebpf_prerequisites,
    find_container_cgroup_id,
    run_sandbox,
    EbpfUnavailable,
    _strip_strace_commands,
)


@pytest.fixture
def runner():
    return CliRunner()


# =========================================================================== #
#  1. CLI Flag Parsing & Validation Tests
# =========================================================================== #


def test_cli_analyze_engine_flag_help(runner):
    """Verify --engine flag is documented in help with default strace."""
    result = runner.invoke(app, ["analyze", "--help"])
    assert result.exit_code == 0
    assert "--engine" in result.stdout
    assert "strace" in result.stdout


def test_cli_check_engine_flag_help(runner):
    """Verify --engine flag is documented in check command help."""
    result = runner.invoke(app, ["check", "--help"])
    assert result.exit_code == 0
    assert "--engine" in result.stdout


def test_cli_analyze_rejects_invalid_engine(runner):
    """Verify analyze rejects an invalid engine choice with exit code 1."""
    result = runner.invoke(app, ["analyze", "dummy-pkg", "--engine=invalid"])
    assert result.exit_code != 0
    assert "Invalid engine 'invalid'" in result.stdout


def test_cli_check_rejects_invalid_engine(runner):
    """Verify check rejects an invalid engine choice with exit code 1."""
    result = runner.invoke(app, ["check", "sample.py", "--engine=invalid"])
    assert result.exit_code != 0
    assert "Invalid engine 'invalid'" in result.stdout


def test_cli_analyze_default_engine_is_strace(runner):
    """Verify analyze defaults to engine='strace' when flag is omitted."""
    with patch("cli.check_docker_preflight"), \
         patch("cli.perform_analysis") as mock_perform, \
         patch("cli.determine_target_type", return_value="pip"):
        mock_perform.return_value = (False, 0.0, {"nodes": []}, {"events": []}, [], [], [], {}, "/tmp/fake.log")
        result = runner.invoke(app, ["analyze", "requests"])
        assert result.exit_code == 0
        assert mock_perform.called
        # Check engine keyword argument passed to perform_analysis
        _, kwargs = mock_perform.call_args
        assert kwargs.get("engine") == "strace"


def test_cli_analyze_explicit_strace(runner):
    """Verify analyze explicitly accepts --engine=strace."""
    with patch("cli.check_docker_preflight"), \
         patch("cli.perform_analysis") as mock_perform, \
         patch("cli.determine_target_type", return_value="pip"):
        mock_perform.return_value = (False, 0.0, {"nodes": []}, {"events": []}, [], [], [], {}, "/tmp/fake.log")
        result = runner.invoke(app, ["analyze", "requests", "--engine=strace"])
        assert result.exit_code == 0
        _, kwargs = mock_perform.call_args
        assert kwargs.get("engine") == "strace"


def test_cli_analyze_ebpf_fails_with_clear_message_on_unsupported_platform(runner):
    """When running --engine=ebpf on non-Linux or without prereqs, fails suggesting --engine=strace."""
    with patch("cli.check_docker_preflight"), \
         patch("sandbox.sandbox.check_ebpf_prerequisites", side_effect=EbpfUnavailable("eBPF engine is only supported on Linux (running on darwin). Suggest using --engine=strace.")):
        result = runner.invoke(app, ["analyze", "requests", "--engine=ebpf"])
        assert result.exit_code == 1
        assert "eBPF Unavailable:" in result.stdout
        assert "Suggest using --engine=strace" in result.stdout


def test_cli_check_ebpf_fails_with_clear_message_on_unsupported_platform(runner):
    """When running check --engine=ebpf without prereqs, fails suggesting --engine=strace."""
    with patch("cli.check_docker_preflight"), \
         patch("sandbox.sandbox.check_ebpf_prerequisites", side_effect=EbpfUnavailable("Kernel BTF (/sys/kernel/btf/vmlinux) is unavailable on this host. Suggest using --engine=strace.")):
        result = runner.invoke(app, ["check", "sample.py", "--engine=ebpf"])
        assert result.exit_code == 1
        assert "eBPF Unavailable:" in result.stdout
        assert "Suggest using --engine=strace" in result.stdout


# =========================================================================== #
#  2. eBPF Prerequisites Validation Tests
# =========================================================================== #


def test_check_ebpf_prerequisites_fails_on_non_linux():
    """Fail with clear message suggesting --engine=strace if platform is not Linux."""
    with patch("sys.platform", "darwin"):
        with pytest.raises(EbpfUnavailable) as exc_info:
            check_ebpf_prerequisites()
        assert "only supported on Linux" in str(exc_info.value)
        assert "Suggest using --engine=strace" in str(exc_info.value)


def test_check_ebpf_prerequisites_fails_on_non_root():
    """Fail with clear message suggesting --engine=strace if not root."""
    with patch("sys.platform", "linux"), \
         patch("os.geteuid", return_value=1000):
        with pytest.raises(EbpfUnavailable) as exc_info:
            check_ebpf_prerequisites()
        assert "requires root privileges" in str(exc_info.value)
        assert "Suggest using --engine=strace" in str(exc_info.value)


def test_check_ebpf_prerequisites_fails_when_btf_unavailable():
    """Fail with clear message suggesting --engine=strace if BTF vmlinux is missing."""
    with patch("sys.platform", "linux"), \
         patch("os.geteuid", return_value=0), \
         patch("os.path.exists", side_effect=lambda p: False if "/sys/kernel/btf/vmlinux" in str(p) else True):
        with pytest.raises(EbpfUnavailable) as exc_info:
            check_ebpf_prerequisites()
        assert "Kernel BTF" in str(exc_info.value)
        assert "Suggest using --engine=strace" in str(exc_info.value)


def test_check_ebpf_prerequisites_fails_when_loader_missing():
    """Fail with clear message suggesting --engine=strace if loader binary not found/executable."""
    with patch("sys.platform", "linux"), \
         patch("os.geteuid", return_value=0), \
         patch("os.path.exists", return_value=True), \
         patch("shutil.which", return_value=None), \
         patch("os.path.isfile", return_value=False):
        with pytest.raises(EbpfUnavailable) as exc_info:
            check_ebpf_prerequisites(loader_path="nonexistent-loader")
        assert "not found or not executable" in str(exc_info.value)
        assert "Suggest using --engine=strace" in str(exc_info.value)


def test_check_ebpf_prerequisites_succeeds_when_all_met():
    """Succeed without error when Linux, root, BTF, and loader are all present."""
    with patch("sys.platform", "linux"), \
         patch("os.geteuid", return_value=0), \
         patch("os.path.exists", return_value=True), \
         patch("shutil.which", return_value="/usr/local/bin/tracetree-loader"):
        # Should not raise
        check_ebpf_prerequisites(loader_path="/usr/local/bin/tracetree-loader")


# =========================================================================== #
#  3. Cgroup v2 Directory & Inode Lookup Tests
# =========================================================================== #


def test_find_container_cgroup_id_via_proc_cgroup():
    """Verify cgroup lookup via /proc/<pid>/cgroup returns directory inode on cgroup v2."""
    mock_container = MagicMock()
    mock_container.id = "test1234"
    mock_container.attrs = {"Id": "test1234", "State": {"Pid": 12345}}

    with patch("sandbox.sandbox._is_cgroup2_filesystem", return_value=True), \
         patch.object(Path, "exists", return_value=True), \
         patch.object(Path, "read_text", return_value="0::/system.slice/docker-test1234.scope\n"), \
         patch.object(Path, "is_dir", return_value=True), \
         patch("os.stat") as mock_stat:
        mock_stat.return_value.st_ino = 987654321
        inode = find_container_cgroup_id(mock_container)
        assert inode == 987654321
        mock_stat.assert_called_with(Path("/sys/fs/cgroup/system.slice/docker-test1234.scope"))


def test_find_container_cgroup_id_fails_if_not_cgroup2fs():
    """Verify RuntimeError is raised with clear message if /sys/fs/cgroup is not cgroup2fs."""
    mock_container = MagicMock()
    mock_container.id = "test1234"
    mock_container.attrs = {"Id": "test1234", "State": {"Pid": 12345}}

    with patch("sandbox.sandbox._is_cgroup2_filesystem", return_value=False):
        with pytest.raises(RuntimeError) as exc_info:
            find_container_cgroup_id(mock_container)
        assert "is not cgroup2fs" in str(exc_info.value)
        assert "--engine=strace" in str(exc_info.value)


def test_find_container_cgroup_id_fails_if_no_host_pid():
    """Verify RuntimeError is raised if State.Pid is missing or 0."""
    mock_container = MagicMock()
    mock_container.id = "test1234"
    mock_container.attrs = {"Id": "test1234", "State": {"Pid": 0}}

    with patch("sandbox.sandbox._is_cgroup2_filesystem", return_value=True):
        with pytest.raises(RuntimeError) as exc_info:
            find_container_cgroup_id(mock_container)
        assert "has no valid host PID" in str(exc_info.value)


def test_find_container_cgroup_id_fails_if_no_cgroup2_entry():
    """Verify RuntimeError is raised if /proc/<pid>/cgroup contains no 0:: line."""
    mock_container = MagicMock()
    mock_container.id = "test1234"
    mock_container.attrs = {"Id": "test1234", "State": {"Pid": 12345}}

    v1_cgroup_content = "1:cpu,cpuacct:/docker/test1234\n2:memory:/docker/test1234\n"

    with patch("sandbox.sandbox._is_cgroup2_filesystem", return_value=True), \
         patch.object(Path, "exists", return_value=True), \
         patch.object(Path, "read_text", return_value=v1_cgroup_content):
        with pytest.raises(RuntimeError) as exc_info:
            find_container_cgroup_id(mock_container)
        assert "No cgroup v2 ('0::') entry found" in str(exc_info.value)


def test_find_container_cgroup_id_fails_if_cgroup_dir_missing():
    """Verify RuntimeError is raised if the resolved cgroup directory does not exist."""
    mock_container = MagicMock()
    mock_container.id = "test1234"
    mock_container.attrs = {"Id": "test1234", "State": {"Pid": 12345}}

    with patch("sandbox.sandbox._is_cgroup2_filesystem", return_value=True), \
         patch.object(Path, "exists", return_value=True), \
         patch.object(Path, "read_text", return_value="0::/system.slice/docker-test1234.scope\n"), \
         patch.object(Path, "is_dir", return_value=False):
        with pytest.raises(RuntimeError) as exc_info:
            find_container_cgroup_id(mock_container)
        assert "does not exist on /sys/fs/cgroup" in str(exc_info.value)


# =========================================================================== #
#  4. Script Stripping & In-Container strace Removal
# =========================================================================== #


def test_strip_strace_commands():
    """Verify in-container strace commands are stripped cleanly for eBPF mode."""
    script = (
        "ip link set eth0 down\n"
        "strace -f -t -e trace=all -yy -s 1000 -o /tmp/strace.log pip install --no-index foo\n"
        "strace -t -f -e trace=file -yy -s 200 -o /tmp/test.log file payload\n"
    )
    stripped = _strip_strace_commands(script)
    assert "strace" not in stripped
    assert "pip install --no-index foo" in stripped
    assert "file payload" in stripped


# =========================================================================== #
#  5. eBPF Path Orchestration With Mocks
# =========================================================================== #


def test_run_sandbox_ebpf_orchestration_flow(tmp_path):
    """
    Test full orchestration in run_sandbox(engine='ebpf'):
    1. Prerequisites checked.
    2. Container started with start gate hold, without in-container strace.
    3. Cgroup id resolved.
    4. EbpfEngine instantiated and started BEFORE gate file is created.
    5. Gate file touched.
    6. Container monitored until exit.
    7. EbpfEngine stopped and parsed_data returned.
    8. Teardown removes container and cleans gate directory.
    """
    mock_docker_client = MagicMock()
    mock_container = MagicMock()
    mock_container.id = "mock_container_abc"
    mock_container.status = "exited"
    mock_container.attrs = {"Id": "mock_container_abc", "State": {"ExitCode": 0, "Pid": 0}}
    mock_docker_client.containers.run.return_value = mock_container
    mock_docker_client.images.get.return_value = True

    execution_order = []

    def mock_ebpf_init(self, cgroup_id, loader_path="tracetree-loader", timeout=None, check_platform=True):
        assert cgroup_id == 777777
        assert loader_path == "test-loader"
        self.cgroup_id = cgroup_id
        self.loader_path = loader_path
        self.timeout = timeout
        self.proc = MagicMock()

    def mock_ebpf_start(self):
        execution_order.append("ebpf_start")

    def mock_ebpf_read_stream(self, timeout=None):
        execution_order.append("ebpf_read_stream")
        return []

    def mock_ebpf_stop(self, timeout=3.0):
        execution_order.append("ebpf_stop")
        return 0

    def mock_ebpf_get_parsed_data(self):
        execution_order.append("ebpf_get_parsed_data")
        return {"events": [{"type": "EXEC", "comm": "python3"}], "flags": [], "stats": {"events_decoded": 1}}

    # Record container run arguments
    passed_script = []
    def mock_containers_run(*args, **kwargs):
        cmd = kwargs.get("command", [])
        if len(cmd) >= 3:
            passed_script.append(cmd[2])
        execution_order.append("container_run")
        return mock_container

    mock_docker_client.containers.run.side_effect = mock_containers_run

    with patch("docker.from_env", return_value=mock_docker_client), \
         patch("sandbox.sandbox.check_ebpf_prerequisites"), \
         patch("sandbox.sandbox.find_container_cgroup_id", return_value=777777), \
         patch("sandbox.sandbox.EbpfEngine.__init__", mock_ebpf_init), \
         patch("sandbox.sandbox.EbpfEngine.start", mock_ebpf_start), \
         patch("sandbox.sandbox.EbpfEngine.read_stream", mock_ebpf_read_stream), \
         patch("sandbox.sandbox.EbpfEngine.stop", mock_ebpf_stop), \
         patch("sandbox.sandbox.EbpfEngine.get_parsed_data", mock_ebpf_get_parsed_data), \
         patch("pathlib.Path.touch", side_effect=lambda: execution_order.append("gate_touched")):

        log_path, parsed = run_sandbox(
            "dummy_pkg",
            target_type="pip",
            engine="ebpf",
            loader_path="test-loader",
        )

        assert Path(log_path).exists() or "_ebpf.json" in str(log_path)
        assert parsed["stats"]["events_decoded"] == 1
        assert len(parsed["events"]) == 1

        # Check script contained start gate hold and NO in-container strace command
        assert len(passed_script) == 1
        assert "tracetree_gate/start" in passed_script[0]
        assert "strace -f -t -e" not in passed_script[0]

        # Verify exact ordering: container_run -> ebpf_start -> gate_touched -> ebpf_stop -> ebpf_get_parsed_data
        assert "container_run" in execution_order
        assert "ebpf_start" in execution_order
        assert "gate_touched" in execution_order
        assert "ebpf_stop" in execution_order
        idx_container = execution_order.index("container_run")
        idx_start = execution_order.index("ebpf_start")
        idx_gate = execution_order.index("gate_touched")
        idx_stop = execution_order.index("ebpf_stop")

        assert idx_container < idx_start < idx_gate < idx_stop

        # Container removal teardown
        mock_container.remove.assert_called_with(force=True)


def test_run_sandbox_ebpf_teardown_when_container_dies_early():
    """Verify clean teardown if container exits immediately or errors."""
    mock_docker_client = MagicMock()
    mock_container = MagicMock()
    mock_container.id = "c_early_die"
    mock_container.status = "exited"
    mock_container.attrs = {"Id": "c_early_die", "State": {"ExitCode": 137, "Pid": 0}}
    mock_docker_client.containers.run.return_value = mock_container

    stopped = []

    with patch("docker.from_env", return_value=mock_docker_client), \
         patch("sandbox.sandbox.check_ebpf_prerequisites"), \
         patch("sandbox.sandbox.find_container_cgroup_id", return_value=12345), \
         patch("sandbox.sandbox.EbpfEngine.start"), \
         patch("sandbox.sandbox.EbpfEngine.read_stream"), \
         patch("sandbox.sandbox.EbpfEngine.stop", side_effect=lambda: stopped.append(True)), \
         patch("sandbox.sandbox.EbpfEngine.get_parsed_data", return_value={"events": [], "flags": ["early exit"], "stats": {}}):

        log_path, parsed = run_sandbox(
            "dummy_pkg",
            target_type="pip",
            engine="ebpf",
        )

        assert mock_container.remove.called
        assert len(stopped) > 0


def test_run_sandbox_strace_unaltered_behavior():
    """Verify engine='strace' maintains unchanged behavior and returns string log path."""
    mock_docker_client = MagicMock()
    mock_container = MagicMock()
    mock_container.id = "c_strace"
    mock_container.status = "exited"
    mock_container.attrs = {"Id": "c_strace", "State": {"ExitCode": 0}}
    mock_docker_client.containers.run.return_value = mock_container

    # Mock get_archive to return a tar containing a dummy strace log
    import io
    import tarfile

    tar_stream = io.BytesIO()
    with tarfile.open(fileobj=tar_stream, mode="w") as tar:
        data = b"1234 10:00:00 execve(\"/bin/ls\", [\"ls\"], 0x0) = 0\n" * 5
        ti = tarfile.TarInfo(name="strace.log")
        ti.size = len(data)
        tar.addfile(ti, io.BytesIO(data))
    tar_stream.seek(0)

    mock_container.get_archive.return_value = ([tar_stream.getvalue()], {})

    with patch("docker.from_env", return_value=mock_docker_client):
        res = run_sandbox("test_pkg", target_type="pip", engine="strace")
        assert isinstance(res, str)
        assert res.endswith("_strace.log")
