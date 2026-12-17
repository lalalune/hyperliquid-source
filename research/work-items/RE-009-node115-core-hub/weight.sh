#!/usr/bin/env bash
set -eu
# Cargo's workspace wrapper gets rustc, --crate-name and the crate first.
if [[ ${2:-} == --crate-name && ${3:-} == hub_handles ]]; then
    exec "$@" -Cllvm-args=-likely-branch-weight=1024
fi
exec "$@"
