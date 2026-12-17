#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
src=src/node115-spot-scalar-conversions
target=artifacts/node/115/hl-node
readelf -v | head -1
readelf -WS "$target" | grep -E 'rela.dyn|\.text |\.rodata '
readelf -wf "$target" | grep -E 'pc=000000000(63efe40..00000000063efeb1|2a80cb0..0000000002a8113f)'
sha256sum "$src"/{src/lib.rs,Cargo.lock}
mkdir -p work
tmp=$(mktemp -d work/interval.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
rustc -V
for opt in 0 3; do
    echo "opt=$opt"
    rustc --edition 2024 --crate-type rlib --crate-name node115_spot_scalar_conversions -C opt-level=$opt "$src/src/lib.rs" -o "$tmp/libspot.rlib"
    rustc --edition 2024 -C opt-level=$opt --extern node115_spot_scalar_conversions="$tmp/libspot.rlib" "$here/check.rs" -o "$tmp/check"
    python3 "$here/verify.py" "$tmp/check"
done
bash "$here/../dual-divisor-consumer/replay.sh" | grep -E '^matched|test result'
