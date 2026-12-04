#!/usr/bin/env python3
"""Harsh workload 3: high-rate openat syscall burst to stress 16 MiB ring buffer."""

from __future__ import annotations

import os
import sys


def _worker(iters: int) -> None:
    o_rdonly = os.O_RDONLY
    for _ in range(iters):
        fd = os.open("/dev/null", o_rdonly)
        os.close(fd)


def main() -> int:
    workers = int(os.environ.get("TT_BURST_WORKERS", "4"))
    iters = int(os.environ.get("TT_BURST_ITERS", "15000"))

    pids = []
    for _ in range(workers):
        pid = os.fork()
        if pid == 0:
            _worker(iters)
            os._exit(0)
        pids.append(pid)

    for pid in pids:
        os.waitpid(pid, 0)

    print(f"ringbuf_burst_openat={workers * iters}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
