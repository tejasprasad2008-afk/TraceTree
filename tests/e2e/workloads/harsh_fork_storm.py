#!/usr/bin/env python3
"""Harsh workload 2: batched spawn-and-reap fork storm staying under pids_limit=100."""

from __future__ import annotations

import os
import sys


def main() -> int:
    waves = int(os.environ.get("TT_FORK_WAVES", "25"))
    batch = int(os.environ.get("TT_FORK_BATCH", "20"))
    use_exec = os.environ.get("TT_FORK_EXEC", "0") == "1"

    total_spawned = 0
    for _ in range(waves):
        pids = []
        for _ in range(batch):
            pid = os.fork()
            if pid == 0:
                if use_exec:
                    os.execv("/bin/true", ["/bin/true"])
                os._exit(0)
            pids.append(pid)
            total_spawned += 1
        for pid in pids:
            os.waitpid(pid, 0)

    print(f"fork_storm_completed={total_spawned}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
