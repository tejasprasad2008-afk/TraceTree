#!/usr/bin/env bash
if [ "${TT_EARLY_KILL:-0}" = "1" ]; then
    kill -9 $$
fi
exit "${TT_EARLY_EXIT_CODE:-0}"
