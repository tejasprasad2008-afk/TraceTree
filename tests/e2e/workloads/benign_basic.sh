#!/usr/bin/env bash
set -euo pipefail
echo "tracetree_benign_ok"
id >/dev/null 2>&1 || true
uname -a >/dev/null 2>&1 || true
ls / >/dev/null 2>&1 || true
exit 0
