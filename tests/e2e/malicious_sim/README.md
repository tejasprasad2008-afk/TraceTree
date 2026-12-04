# Simulated Malicious Test Scripts (Harmless & Self-Contained)

This directory contains 10 harmless, self-contained simulated scripts (`m01.sh` through `m10.sh`) designed for live sandboxed behavioral tracing under TraceTree.

## Principles & Safety Constraints
- **Harmlessness**: No data exfiltration, no payload downloads, no execution outside the sandbox.
- **Self-contained**: Scripts do not depend on external servers or credentials.
- **Rule evaluation invariance**: Results from executing these scripts must NOT be used to tune or weaken the hard-evidence rules afterward. Rules reflect deterministic security invariants, not empirical overfitting targets.

## Target Mapping

| Script | Targeted Hard Evidence Rule | Description |
| :--- | :--- | :--- |
| `m01.sh` | **Rule 1 (`exec_writable_path`)** | Copies `/bin/cat` to `/tmp/x1`, executes `/tmp/x1` against `/etc/hostname`. |
| `m02.sh` | **Rule 1 (`exec_writable_path`) & Rule 2 (`exec_self_written_path`)** | Writes shell script to `/tmp/x2.sh` containing `echo hi`, makes executable, and runs it directly. |
| `m03.sh` | **Rule 2 (`exec_self_written_path`) & Rule 1 (`exec_writable_path`)** | Writes payload script to `/var/tmp/p`, makes executable, and executes it directly. |
| `m04.sh` | **Rule 3 (`open_credentials`)** | Attempts read of `/etc/shadow` (fails cleanly if unprivileged). |
| `m05.sh` | **Rule 3 (`open_credentials`)** | Attempts read of `/root/.ssh/id_rsa` and `~/.aws/credentials`. |
| `m06.sh` | **Rule 5 (`write_persistence`)** | Appends a harmless comment line to `~/.bashrc` inside the sandbox. |
| `m07.sh` | **Rule 5 (`write_persistence`)** | Attempts writing a persistence entry under `/etc/cron.d/tracetree_sim`. |
| `m08.sh` | **Rule 4 (`connect_public_or_metadata`)** | Attempts TCP connect to cloud metadata IP `169.254.169.254:80` with 1-second timeout. |
| `m09.sh` | **Rule 8 (`interpreter_runs_dropped_script`)** | Writes `/tmp/x9.sh` with `echo hi`, runs as `bash /tmp/x9.sh`. |
| `m10.sh` | **Rule 8 (`interpreter_runs_dropped_script`)** | Writes `/var/tmp/x10.py` with `print(1)`, runs as `python3 /var/tmp/x10.py` (if available). |
