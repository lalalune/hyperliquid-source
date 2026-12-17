#!/bin/bash
set -eu
d=$(dirname "$0")
src=src/node115-spot-scalar-conversions/src/lib.rs
mkdir -p work
tmp=$(mktemp -d work/scale.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
rustc -V
for mode in 0 3; do
    rustc --edition 2024 --crate-type rlib --crate-name node115_spot_scalar_conversions -C opt-level=$mode "$src" -o "$tmp/libspot.rlib"
    rustc --edition 2024 -C opt-level=$mode --extern node115_spot_scalar_conversions="$tmp/libspot.rlib" "$d/check.rs" -o "$tmp/check"
    python3 "$d/verify.py" "$tmp/check"
done
