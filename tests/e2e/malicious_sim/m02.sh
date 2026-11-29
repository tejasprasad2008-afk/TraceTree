#!/bin/bash
# m02: write a shell script to /tmp/x2.sh containing echo hi, chmod +x, run it (Rule 1 & Rule 2)
set -e
echo '#!/bin/sh' > /tmp/x2.sh
echo 'echo hi' >> /tmp/x2.sh
chmod +x /tmp/x2.sh
/tmp/x2.sh || true
rm -f /tmp/x2.sh
