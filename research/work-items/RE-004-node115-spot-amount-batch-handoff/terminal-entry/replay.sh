#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
src=src/node115-spot-scalar-conversions
t=artifacts/node/115/hl-node
sha256sum "$t" "$src"/{src/lib.rs,src/indexed.rs,Cargo.lock}
rustc -V
objdump -v | head -1
readelf -WS "$t" | grep -E '\.text |\.rodata '
readelf -wf "$t" |grep -E "pc=0*(2d32af0|2d30eb0|2a81550)\."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export PYTHONPATH="$here/../quantity-accumulation"
for opt in 0 3; do
    echo opt=$opt
    rustc --edition 2024 --crate-type rlib --crate-name node115_spot_scalar_conversions -C opt-level=$opt "$src/src/lib.rs" -o "$tmp/libspot.rlib"
    rustc --edition 2024 -C opt-level=$opt --extern node115_spot_scalar_conversions="$tmp/libspot.rlib" "$here/check.rs" -o "$tmp/check"
    python3 -B "$here/verify.py" "$tmp/check"
done
cargo test --offline --locked --manifest-path "$src/Cargo.toml" 2>&1 | grep 'test result'
sha256sum "$src/tests/view_vectors.tsv"
readelf -rW "$t" |grep '00000000064df508 '
for range in 2d32af0:2d32dde 2d31430:2d3145a 2d31122:2d3114f 2a81550:2a815d1 2a81940:2a819bb; do
    objdump -w -Mintel -d --start-address=0x${range%:*} --stop-address=0x${range#*:} "$t" | sed 's/ <.*//'
done
