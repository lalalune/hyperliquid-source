#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
src=src/node115-spot-scalar-conversions
target=artifacts/node/115/hl-node
readelf -v | head -1
readelf -WS "$target" | grep -E 'rela.dyn|\.text |\.rodata '
readelf -wf "$target" | grep -E 'pc=000000000(3c087b0|3ed2180|3ed2280|47172c0|45927a0)'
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
    python3 "$here/../indexed-key/verify.py" "$tmp/check"
done
readelf -wf "$target" | grep -E 'pc=0*(2a81550|2d32af0)\.'
readelf -rW "$target" | grep '00000000064e5a60 '
for range in 2d32c35:2d32c55 2a81550:2a81a68; do
    objdump -w -Mintel -d --start-address=0x${range%:*} --stop-address=0x${range#*:} "$target" | sed 's/ <.*//'
done
bash "$here/../terminal-entry/replay.sh" | grep -E '^matched|test result|2598'
bash "$here/../indexed-key/replay.sh" | grep '^matched'
