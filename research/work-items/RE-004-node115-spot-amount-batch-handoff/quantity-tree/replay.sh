#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
src=src/node115-spot-scalar-conversions
target=artifacts/node/115/hl-node
readelf -v | head -1
readelf -WS "$target" | grep -E 'rela.dyn|\.text '
readelf -wf "$target" | grep -E "pc=0*(2d301b0|4524e40|24cd630|2a81550)\."
readelf -rW "$target" | grep '^0*64e4ea8'
sha256sum "$src"/{src/lib.rs,src/indexed.rs,Cargo.lock}
mkdir -p work
tmp=$(mktemp -d work/spot.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
rustc -V
export PYTHONPATH="$here/../quantity-accumulation"
for pass in 1 2; do
    rustc --edition 2024 --crate-type lib -O --emit=obj "$src/src/lib.rs" -o "$tmp/ring.o"
    section=$(objdump -h "$tmp/ring.o" | awk '/.text.*Store8selected/{print $2}')
    objdump -dr -Mintel -j "$section" "$tmp/ring.o" | sed "s|$tmp/||" | sed 's/ *$//'
    objcopy -O binary -j "$section" "$tmp/ring.o" "$tmp/body"
    sha256sum "$tmp/body" | cut -d" " -f1
done
for opt in 0 3; do
    echo "opt=$opt"
    rustc --edition 2024 --crate-type rlib --crate-name node115_spot_scalar_conversions -C opt-level=$opt "$src/src/lib.rs" -o "$tmp/libspot.rlib"
    rustc --edition 2024 -C opt-level=$opt --extern node115_spot_scalar_conversions="$tmp/libspot.rlib" "$here/check.rs" -o "$tmp/check"
    python3 -B "$here/verify.py" "$tmp/check" "$opt"
done
cargo test --offline --locked --manifest-path "$src/Cargo.toml" 2>&1 | grep 'test result'
for packet in quantity-accumulation quantity-ring; do
    bash "$here/../$packet/replay.sh" | grep -E '^matched|test result'
done
