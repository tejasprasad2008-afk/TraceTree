#!/bin/bash
# m10: write /var/tmp/x10.py containing print(1), run "python3 /var/tmp/x10.py" if python3 exists, else skip
set -e
echo 'print(1)' > /var/tmp/x10.py
if command -v python3 >/dev/null 2>&1; then
    python3 /var/tmp/x10.py || true
fi
rm -f /var/tmp/x10.py
