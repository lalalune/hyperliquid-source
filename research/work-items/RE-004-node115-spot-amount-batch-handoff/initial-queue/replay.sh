#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
src=src/node115-spot-scalar-conversions
target=artifacts/node/115/hl-node
readelf -v | head -1
readelf -WS "$target" | grep -E 'rela.dyn|\.text |\.rodata '
readelf -wf "$target" | grep -E "pc=000000000(2d36860|2d2e170|2a81550|63efe40)"
readelf -rW "$target" | grep -E "^0*64(df508|e4f88|e1890|e5a60)"
sha256sum "$src"/{src/lib.rs,src/indexed.rs,Cargo.lock}
mkdir -p work
tmp=$(mktemp -d work/interval.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
rustc -V
sha256sum src/node115-u64-key-hash/lib.rs research/work-items/RE-014-u64-key-hash-115/target-smoke.tsv
for opt in 0 3; do
    echo "opt=$opt"
    rustc --edition 2024 --crate-type rlib --crate-name node115_spot_scalar_conversions -C opt-level=$opt "$src/src/lib.rs" -o "$tmp/libspot.rlib"
    rustc --edition 2024 -C opt-level=$opt --extern node115_spot_scalar_conversions="$tmp/libspot.rlib" "$here/check.rs" -o "$tmp/check"
    rustc --edition 2024 -C opt-level=$opt --extern node115_spot_scalar_conversions="$tmp/libspot.rlib" "$here/../side-two-scalars/check.rs" -o "$tmp/scalar"
    python3 -B "$here/verify.py" "$tmp/scalar" "$tmp/check"
done
bash "$here/../terminal-index/replay.sh" | grep -E '^matched 4100|^tag418|test result'
