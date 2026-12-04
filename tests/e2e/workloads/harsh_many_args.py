#!/usr/bin/env python3
"""Harsh workload 1b: execute child with 16 args exceeding MAX_ARGS=8."""

from __future__ import annotations

import subprocess
import sys


def main() -> int:
    args = [f"arg_{i:02d}_" + ("x" * 20) for i in range(1, 17)]
    subprocess.run(["/bin/echo", *args], check=True, stdout=subprocess.DEVNULL)
    return 0


if __name__ == "__main__":
    sys.exit(main())
