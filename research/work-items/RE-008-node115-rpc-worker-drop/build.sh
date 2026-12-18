#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
root=$(git rev-parse --show-toplevel)
out=$(mktemp -d "$root/work/rpc-worker.XXXXXXXX")
trap 'rm -rf "$out"' EXIT
rustc +1.95.0 -Vv
for pass in first second; do
    dest=$out/$pass
    mkdir -p "$dest"/{regular,short}
    rustc +1.95.0 --edition=2021 --crate-type=rlib -Copt-level=0 --out-dir="$dest" up.rs
    flags=(--edition=2021 --crate-type=cdylib --emit=obj -Copt-level=2 -Ccodegen-units=1
           -Coverflow-checks=yes --extern "up=$dest/libup.rlib")
    rustc +1.95.0 "${flags[@]}" --out-dir="$dest/regular" rpc.rs
    rustc +1.95.0 "${flags[@]}" --cfg short_gate --out-dir="$dest/short" rpc.rs
done
python3 -B census.py "$out" "$@"
