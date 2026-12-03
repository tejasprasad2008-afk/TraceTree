#!/bin/bash
# m09: write /tmp/x9.sh with echo hi, run it as "bash /tmp/x9.sh" (Rule 8: interpreter_runs_dropped_script)
set -e
echo '#!/bin/sh' > /tmp/x9.sh
echo 'echo hi' >> /tmp/x9.sh
chmod +x /tmp/x9.sh
bash /tmp/x9.sh || true
rm -f /tmp/x9.sh
