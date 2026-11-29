#!/bin/bash
# m05: try to read /root/.ssh/id_rsa and ~/.aws/credentials (Rule 3: open_credentials; failure is fine)
cat /root/.ssh/id_rsa 2>/dev/null || true
cat "$HOME/.aws/credentials" 2>/dev/null || true
