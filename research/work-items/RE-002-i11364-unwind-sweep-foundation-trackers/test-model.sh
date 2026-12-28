#!/usr/bin/env bash
# Link only a synthetic test driver with the Rust standard allocator.
set -euo pipefail
deps="$1/wide/x86_64-unknown-linux-gnu/release/deps"
externs=()
for lib in base chrono; do
    files=("$deps"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    externs+=(--extern "$lib=${files[0]}")
done
rustc +1.95.0 --edition=2024 --test -Copt-level=3 -Coverflow-checks=yes -Clto=thin \
    -L "dependency=$1/wide/release/deps" -L "dependency=$deps" "${externs[@]}" "$(dirname "$0")/model.rs" -o "$1/test-model"
FIXTURES=$(mktemp -d "$1/fixtures.XXXXXXXX") "$1/test-model" --test-threads=1
