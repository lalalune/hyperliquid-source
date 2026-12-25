#!/usr/bin/env bash
# RUSTC_WRAPPER for the probe workspace: only the upstream probe crate gets -Zshare-generics=yes
# (RUSTC_BOOTSTRAP=1 for that crate alone). Every other invocation runs unchanged.
set -euo pipefail
rustc=$1
shift
for a in "$@"; do
    if [ "$a" = hl_core_p02_up ]; then
        RUSTC_BOOTSTRAP=1 exec "$rustc" "$@" -Zshare-generics=yes
    fi
done
exec "$rustc" "$@"
