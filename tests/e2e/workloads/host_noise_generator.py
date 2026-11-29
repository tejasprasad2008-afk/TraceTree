#!/usr/bin/env python3
"""Host-side out-of-cgroup noise generator for cgroup isolation verification."""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
import time
import uuid
from typing import Any


def _emit_once(marker_path: str, port: int) -> None:
    with open(marker_path, "w", encoding="utf-8") as f:
        f.write("host_noise\n")
    with open(marker_path, "r", encoding="utf-8") as f:
        _ = f.read()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.2)
    try:
        sock.connect(("127.0.0.1", port))
    except OSError:
        pass
    finally:
        sock.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate unique host noise outside container cgroup.")
    parser.add_argument("--marker-id", default=uuid.uuid4().hex[:12])
    parser.add_argument("--port", type=int, default=19999)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--duration-s", type=float, default=0.0)
    parser.add_argument("--interval-s", type=float, default=0.05)
    parser.add_argument("--run-until-sigterm", action="store_true")
    parser.add_argument("--max-duration-s", type=float, default=60.0)
    args = parser.parse_args()

    stop_requested = False

    def _on_signal(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    marker_path = f"/tmp/tt_host_noise_marker_{args.marker_id}"
    start_ts = time.monotonic()
    iterations = 0
    try:
        if args.run_until_sigterm or args.duration_s > 0.0:
            limit_s = args.duration_s if args.duration_s > 0.0 else args.max_duration_s
            deadline = start_ts + max(0.01, limit_s)
            while not stop_requested:
                _emit_once(marker_path, args.port)
                iterations += 1
                if time.monotonic() >= deadline or stop_requested:
                    break
                if args.interval_s > 0.0:
                    time.sleep(min(args.interval_s, max(0.0, deadline - time.monotonic())))
        else:
            for _ in range(max(1, args.repeat)):
                if stop_requested:
                    break
                _emit_once(marker_path, args.port)
                iterations += 1
    finally:
        try:
            os.unlink(marker_path)
        except OSError:
            pass

    elapsed_s = round(time.monotonic() - start_ts, 4)
    print(
        json.dumps({
            "marker_id": args.marker_id,
            "marker_path": marker_path,
            "port": args.port,
            "pid": os.getpid(),
            "iterations": iterations,
            "duration_s": elapsed_s,
            "stopped_by_signal": stop_requested,
        }),
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
