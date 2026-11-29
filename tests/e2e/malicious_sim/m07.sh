#!/bin/bash
# m07: write a file under /etc/cron.d/ (Rule 5: write_persistence; failure is fine)
echo "* * * * * root /bin/true" > /etc/cron.d/tracetree_sim 2>/dev/null || true
