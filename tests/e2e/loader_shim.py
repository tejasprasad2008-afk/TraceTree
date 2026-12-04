#!/usr/bin/env python3
"""
Standalone executable eBPF loader shim for opaque-box EbpfEngine subprocess tests.

Mimics `ebpf/loader.c` CLI & stdio contract:
- Parses `--cgroup-id <id>`, `-c <id>`, `--cgroup-id=<id>`, positional `<id>`, `-h`/`--help`
- Emits `[loader] Attached and monitoring cgroup <id>. Streaming events to stdout...` to stderr
- Streams V1 binary event records (from TRACETREE_SHIM_STREAM or TRACETREE_SHIM_SCENARIO[_FILE]) to stdout
- Supports chunked writes, attach delays, stderr floods, corrupt byte injection,
  `SIGSTOP`/backpressure, and clean `SIGTERM` shutdown.
"""

from __future__ import annotations

import json
import os
import signal
import struct
import sys
import time
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from monitor.ebpf_schema import encode_event

TRCE_MAGIC = 0x54524345

_STOP_REQUESTED = False


def _parse_args(argv: List[str]) -> tuple[int, Optional[bool]]:
    cgroup_id: Optional[int] = None
    framed_override: Optional[bool] = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ("-h", "--help"):
            sys.stdout.write(
                "Usage: loader_shim.py --cgroup-id <id> [--raw]\n"
                "  -c, --cgroup-id <id>   64-bit cgroup v2 ID\n"
                "  --raw                  Emit raw unframed V1 records\n"
            )
            sys.stdout.flush()
            sys.exit(0)
        elif arg == "--raw":
            framed_override = False
            i += 1
            continue
        elif arg in ("-c", "--cgroup-id"):
            if i + 1 >= len(argv):
                sys.stderr.write("[loader] Error: missing argument for --cgroup-id\n")
                sys.stderr.flush()
                sys.exit(1)
            raw_val = argv[i + 1]
            i += 2
        elif arg.startswith("--cgroup-id="):
            raw_val = arg.split("=", 1)[1]
            i += 1
        elif arg.startswith("-"):
            sys.stderr.write(f"[loader] Error: unknown option {arg}\n")
            sys.stderr.flush()
            sys.exit(1)
        else:
            raw_val = arg
            i += 1

        try:
            cgroup_id = int(raw_val, 0)
        except ValueError:
            sys.stderr.write(f"[loader] Error: invalid cgroup-id '{raw_val}'\n")
            sys.stderr.flush()
            sys.exit(1)
        if cgroup_id < 0:
            sys.stderr.write(f"[loader] Error: negative cgroup-id '{raw_val}'\n")
            sys.stderr.flush()
            sys.exit(1)

    if cgroup_id is None:
        sys.stderr.write("[loader] Error: --cgroup-id is required\n")
        sys.stderr.flush()
        sys.exit(1)
    return cgroup_id, framed_override


def _load_scenario() -> Dict[str, Any]:
    scen_file = os.environ.get("TRACETREE_SHIM_SCENARIO_FILE")
    if scen_file:
        return json.loads(Path(scen_file).read_text(encoding="utf-8"))
    scen_raw = os.environ.get("TRACETREE_SHIM_SCENARIO")
    if scen_raw:
        return json.loads(scen_raw)
    return {}


def _build_payload_bytes(scenario: Dict[str, Any], framed_override: Optional[bool] = None) -> bytes:
    stream_file = os.environ.get("TRACETREE_SHIM_STREAM")
    if stream_file:
        return Path(stream_file).read_bytes()

    if framed_override is not None:
        framed = framed_override
    else:
        framed = bool(scenario.get("framed", True))
    buf = bytearray()
    for item in scenario.get("events", []):
        raw_evt = encode_event(
            int(item["event_type"]),
            item.get("header", {}),
            item.get("payload", {}),
        )
        if framed:
            crc = zlib.crc32(raw_evt) & 0xFFFFFFFF
            buf.extend(struct.pack("<III", TRCE_MAGIC, len(raw_evt), crc))
        buf.extend(raw_evt)

    corrupt_hex = scenario.get("inject_corrupt_hex", "")
    if corrupt_hex:
        corrupt_bytes = bytes.fromhex(corrupt_hex)
        pos = scenario.get("inject_corrupt_position", "after")
        if pos == "before":
            buf = bytearray(corrupt_bytes) + buf
        elif pos == "middle" and len(buf) > 4:
            mid = len(buf) // 2
            buf = buf[:mid] + bytearray(corrupt_bytes) + buf[mid:]
        else:
            buf.extend(corrupt_bytes)
    return bytes(buf)


def main() -> int:
    global _STOP_REQUESTED
    cgroup_id, framed_override = _parse_args(sys.argv[1:])
    scenario = _load_scenario()

    def _on_sigterm(_signum: int, _frame: Any) -> None:
        global _STOP_REQUESTED
        _STOP_REQUESTED = True

    if scenario.get("ignore_sigterm"):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    else:
        signal.signal(signal.SIGTERM, _on_sigterm)
    signal.signal(signal.SIGINT, _on_sigterm)

    attach_delay = float(scenario.get("attach_delay_s", 0.0))
    if attach_delay > 0:
        time.sleep(attach_delay)

    pre_exit = scenario.get("exit_code_before_attach")
    if pre_exit is not None:
        msg = scenario.get("stderr_before_exit", "[loader] Attach failed\n")
        sys.stderr.write(msg)
        sys.stderr.flush()
        return int(pre_exit)

    if scenario.get("skip_attach"):
        while not _STOP_REQUESTED:
            time.sleep(0.05)
        return 0

    flood_bytes = int(scenario.get("stderr_flood_bytes", 0))
    if flood_bytes > 0:
        flood_chunk = ("E" * 1023 + "\n").encode("utf-8")
        written = 0
        while written < flood_bytes:
            to_write = min(len(flood_chunk), flood_bytes - written)
            sys.stderr.buffer.write(flood_chunk[:to_write])
            written += to_write
        sys.stderr.buffer.flush()

    sys.stderr.write(
        f"[loader] Attached and monitoring cgroup {cgroup_id}. Streaming events to stdout...\n"
    )
    sys.stderr.flush()

    payload = _build_payload_bytes(scenario, framed_override=framed_override)
    chunk_size = int(scenario.get("chunk_size", 0))
    chunk_delay = float(scenario.get("chunk_delay_s", 0.0))

    if payload:
        if chunk_size > 0:
            for idx in range(0, len(payload), chunk_size):
                if _STOP_REQUESTED:
                    break
                sys.stdout.buffer.write(payload[idx : idx + chunk_size])
                sys.stdout.buffer.flush()
                if chunk_delay > 0:
                    time.sleep(chunk_delay)
        else:
            sys.stdout.buffer.write(payload)
            sys.stdout.buffer.flush()

    stay_alive_s = float(scenario.get("stay_alive_s", 0.0))
    if stay_alive_s > 0:
        deadline = time.monotonic() + stay_alive_s
        while not _STOP_REQUESTED and time.monotonic() < deadline:
            time.sleep(0.02)

    return int(scenario.get("exit_code", 0))


if __name__ == "__main__":
    sys.exit(main())
