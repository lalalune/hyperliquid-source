#!/usr/bin/env bash
set -eu
if [[ "$2" = --crate-name && "$3" = rocksdb ]]; then
    for a in "$@"; do
        if [[ "$a" == */rocksdb-0.21.0/src/lib.rs ]]; then
            exec "$@" "--remap-path-prefix=${a%/src/lib.rs}=./z_vendor/rocksdb"
        fi
    done
    echo "expected cached rocksdb 0.21.0" >&2
    exit 11
fi
if [[ "$2" = --crate-name && "$3" = hub_ownership && "$CASE" != original ]]; then
    exec "$@" -Cllvm-args=-two-entry-phi-node-folding-threshold=0
fi
exec "$@"

