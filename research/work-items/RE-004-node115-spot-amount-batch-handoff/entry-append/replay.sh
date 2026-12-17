#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
src=src/node115-spot-scalar-conversions
target=artifacts/node/115/hl-node
readelf -v | head -1
readelf -WS "$target" | grep -E 'rela.dyn|\.text |\.rodata '
readelf -wf "$target" | grep pc=0000000002d36860
readelf -rW "$target" | grep -E "^0*64(df508|e4f88)"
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
    python3 "$here/verify.py" "$tmp/check"
done
bash "$here/../batch-output/replay.sh" | grep -E '^matched|test result'
