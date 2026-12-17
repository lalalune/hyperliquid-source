#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
src=src/node115-spot-scalar-conversions
t=artifacts/node/115/hl-node
sha256sum "$t" "$src"/{src/lib.rs,src/indexed.rs,Cargo.lock}
rustc -V
objdump -v | head -1
readelf -WS "$t" | grep -E '\.text |\.rodata '
readelf -wf "$t" |grep -E "pc=0*(2d2e170|237a500|24cd630|24bfeb0|26de500|23a94f0)\."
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
for range in 2d2e39d:2d2e8ff 23a94f0:23a9688 24bfeb0:24bffd1 26de500:26de664; do
    objdump -w -Mintel -d --start-address=0x${range%:*} --stop-address=0x${range#*:} "$t" | sed 's/ <.*//'
done
bash "$here/../tree-demotion/replay.sh" | grep "^matched 2048"
