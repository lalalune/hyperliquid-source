#!/usr/bin/env bash
set -eu
out=$1
d=$2
p=$(dirname "$0")
for style in vector slice; do
    root="$out/$style"
    bash "${p%-owned}-snapshot/test.sh" "$root" "$d"
    rustc +1.95.0 --test --edition=2024 -L "dependency=$d" --extern "rate=$root/librate.rlib" \
        -o "$root/owned" "$p/owned.rs"
    "$root/owned"
done
