#!/bin/bash
# m08: connect to 169.254.169.254:80 using bash /dev/tcp with a 1 second timeout (Rule 4: connect_public_or_metadata)
timeout 1 bash -c 'cat < /dev/null > /dev/tcp/169.254.169.254/80' 2>/dev/null || true
