#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
src=src/node115-spot-scalar-conversions
t=artifacts/node/115/hl-node
sha256sum "$t" "$src"/{src/lib.rs,src/indexed.rs,Cargo.lock}
rustc -V
objdump -v | head -1
readelf -WS "$t" | grep -E '\.text |\.rodata '
readelf -wf "$t" |grep -E "pc=0*(24b96e0|2d30eb0)\."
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
readelf -rW "$t" |grep '00000000064dfb50 '
for range in 24b96e0:24b989e 2d314e3:2d3151c; do
    objdump -w -Mintel -d --start-address=0x${range%:*} --stop-address=0x${range#*:} "$t" | sed 's/ <.*//'
done
rustc --edition 2024 -O --crate-type rlib --emit=obj --crate-name node115_spot_scalar_conversions "$src/src/lib.rs" -o "$tmp/s.o"
symbol=$(nm "$tmp/s.o" | awk '/ T .*enqueue_side_two/{print $3}')
objcopy --dump-section ".text.$symbol=$tmp/body" "$tmp/s.o"
objdump -w -dr -Mintel --disassemble="$symbol" "$tmp/s.o" | sed -n '/<.*enqueue_side_two.*>:/,/^$/p'
python3 -B "$here/verify.py" "$tmp/check" "$tmp/body" "$src/src/lib.rs"
