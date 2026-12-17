#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
src=src/node115-spot-scalar-conversions
target=artifacts/node/115/hl-node
readelf -v | head -1
readelf -WS "$target" | grep -E 'rela.dyn|\.text '
readelf -wf "$target" | grep -E "pc=0*(2d301b0|4524e40|24cd630|2a81550)\."
readelf -rW "$target" | grep -E '^0*64(e4ea8|e80f0|e1890)'
sha256sum "$src"/{src/lib.rs,src/indexed.rs,Cargo.lock}
mkdir -p work
tmp=$(mktemp -d work/spot.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
rustc -V
export PYTHONPATH="$here/../quantity-accumulation"
for opt in 0 3; do
    echo "opt=$opt"
    rustc --edition 2024 --crate-type rlib --crate-name node115_spot_scalar_conversions -C opt-level=$opt "$src/src/lib.rs" -o "$tmp/libspot.rlib"
    rustc --edition 2024 -C opt-level=$opt --extern node115_spot_scalar_conversions="$tmp/libspot.rlib" "$here/check.rs" -o "$tmp/check"
    rustc --edition 2024 -C opt-level=$opt --extern node115_spot_scalar_conversions="$tmp/libspot.rlib" "$here/../side-two-scalars/check.rs" -o "$tmp/scalar"
    python3 -B "$here/verify.py" "$tmp/scalar" "$tmp/check" | grep -E "^(matched|BT |control|Missing|Bypassed|TokenIndex|PairIndex|DecimalScale|decoded|a6e2897c|table|RELA)"
done
cargo test --offline --locked --manifest-path "$src/Cargo.toml" 2>&1 | grep 'test result'
bash "$here/../quantity-tree/replay.sh" | grep -E '^matched|stride corruption'
