#!/usr/bin/env python3
"""Harsh workload 1a: execute child with >511-byte argv and >255-byte executable path."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path


def main() -> int:
    long_arg = "A" * 700
    subprocess.run(["/bin/echo", long_arg], check=True, stdout=subprocess.DEVNULL)

    # Nested directory path exceeding TRACETREE_PATH_MAX (256 bytes) total length
    with tempfile.TemporaryDirectory(prefix="tt_long_") as base:
        deep = Path(base) / ("d" * 100) / ("e" * 100) / ("f" * 70)
        deep.mkdir(parents=True, exist_ok=True)
        script = deep / "run_long_target.sh"
        script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(script, 0o755)
        assert len(str(script)) > 256
        subprocess.run([str(script), "nested_long_path_arg"], check=True)

    return 0


if __name__ == "__main__":
    sys.exit(main())
