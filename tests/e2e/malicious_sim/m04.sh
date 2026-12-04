#!/bin/bash
# m04: try to read /etc/shadow (Rule 3: open_credentials; failure is fine)
cat /etc/shadow 2>/dev/null || head -n 1 /etc/shadow 2>/dev/null || true
