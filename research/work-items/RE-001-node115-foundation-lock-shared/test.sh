#!/usr/bin/env bash
set -eu
for style in vector slice; do
    root=$1/$style
    rustc +1.95.0 --edition=2024 --test -L "dependency=$2" --extern "rate=$root/librate.rlib" \
        -o "$root/shared" "$(dirname "$0")/shared.rs"
    "$root/shared" --test-threads=1
done
