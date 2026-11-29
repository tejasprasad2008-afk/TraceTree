#!/bin/bash
# m03: write a file to /var/tmp/p, chmod +x, run it (Rule 2: exec_self_written_path & Rule 1: exec_writable_path)
set -e
echo '#!/bin/sh' > /var/tmp/p
echo 'echo self_written_payload' >> /var/tmp/p
chmod +x /var/tmp/p
/var/tmp/p || true
rm -f /var/tmp/p
