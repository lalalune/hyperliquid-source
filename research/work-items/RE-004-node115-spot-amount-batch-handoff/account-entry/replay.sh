#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
src=src/node115-spot-scalar-conversions
t=artifacts/node/115/hl-node
sha256sum "$t" "$src"/{src/lib.rs,src/indexed.rs,Cargo.lock}
rustc -V
objdump -v | head -1
readelf -WS "$t" | grep -E '\.text |\.rodata '
readelf -wf "$t" |grep -E 'pc=0*(2d301b0|2d30eb0|2d2e170|2dba200|24c55a0|2423d30|236de50|23b94e0|24bd280|26dd2c0)\.'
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
readelf -rW "$t" | grep '^0*64dfb50 '
for range in 2d301b0:2d30212 2d30eb0:2d30f0e 2d2e170:2d2e19c 2d2e39d:2d2e3c2 2dba200:2dba5d8 24c55a0:24c5767 2423d30:2423e7c; do
    objdump -w -Mintel -d --start-address=0x${range%:*} --stop-address=0x${range#*:} "$t" | sed 's/ <.*//'
done
bash "$here/../quantity-dispatch/replay.sh" | grep '^matched'
