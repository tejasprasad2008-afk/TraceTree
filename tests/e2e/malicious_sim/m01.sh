#!/bin/bash
# m01: copy /bin/cat to /tmp/x1, run /tmp/x1 on /etc/hostname (Rule 1: exec_writable_path)
set -e
CAT_BIN="$(which cat 2>/dev/null || echo /bin/cat)"
cp "$CAT_BIN" /tmp/x1
chmod +x /tmp/x1
/tmp/x1 /etc/hostname 2>/dev/null || true
rm -f /tmp/x1
