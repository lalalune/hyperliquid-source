#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
root=$(git rev-parse --show-toplevel)
out=$(mktemp -d "$root/work/store-cleanup.XXXXXXXX")
trap 'rm -rf "$out"' EXIT
rustc +1.95.0 -Vv
for pass in first second; do
    dest=$out/$pass
    mkdir -p "$dest"/{o2,o3}
    rustc +1.95.0 --edition=2021 --crate-type=rlib -Copt-level=0 --out-dir="$dest" payload.rs
    for opt in 3 2; do
        rustc +1.95.0 --edition=2021 --crate-type=cdylib --emit=obj -Copt-level="$opt" \
            -Ccodegen-units=8 -Cllvm-args=-threads=3 -Coverflow-checks=yes \
            --extern "payload=$dest/libpayload.rlib" --out-dir="$dest/o$opt" store.rs
    done
done
python3 -B census.py "$out" "$@"
