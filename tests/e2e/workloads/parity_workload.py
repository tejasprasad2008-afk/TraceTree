#!/usr/bin/env python3
"""Deterministic multi-syscall parity workload for strace vs --engine=ebpf."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import threading


def main() -> int:
    # 1. fork + execve children
    echo_bin = shutil.which("echo") or "/bin/echo"
    true_bin = shutil.which("true") or "/bin/true"
    subprocess.run([echo_bin, "tracetree_parity_child"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([true_bin], check=True)

    # 2. openat on /etc/passwd and a deterministic temp file
    with open("/etc/passwd", "rb") as f:
        _ = f.read(64)

    tmp_file = f"/tmp/tt_parity_file_{os.getpid()}.txt"
    with open(tmp_file, "w", encoding="utf-8") as f:
        f.write("parity_payload\n")
    with open(tmp_file, "r", encoding="utf-8") as f:
        _ = f.read()
    try:
        os.unlink(tmp_file)
    except OSError:
        pass

    # 3. Deterministic loopback TCP connect (works even when eth0 is disabled)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cli.settimeout(2.0)
    t = None
    try:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def _accept_once() -> None:
            try:
                conn, _ = srv.accept()
                conn.close()
            except OSError:
                pass

        t = threading.Thread(target=_accept_once, daemon=True)
        t.start()
        cli.connect(("127.0.0.1", port))
    except OSError:
        # In restricted sandboxes where AF_INET loopback connect/bind is denied,
        # the connect attempt syscall was still exercised without crashing.
        pass
    finally:
        cli.close()
        srv.close()
        if t is not None:
            t.join(timeout=1.0)

    return 0


if __name__ == "__main__":
    sys.exit(main())
