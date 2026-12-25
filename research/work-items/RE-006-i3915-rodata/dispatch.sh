#!/usr/bin/env bash
# Keep each arm visible to the linker independently.
set -euo pipefail
out=$(realpath "${1:?pass an existing primary build directory}")
src=$(dirname "$0")/dispatch.rs
common=(rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes
    --extern node115_orderbook="$out/anchors/release/libnode115_orderbook.rlib"
    -L "dependency=$out/anchors/release/deps")
"${common[@]}" --crate-type=lib --emit=obj -Cllvm-args=-basic-block-sections=all \
    -Cllvm-args=-unique-basic-block-section-names "$src" -o "$out/dispatch.o"
"${common[@]}" --test "$src" -o "$out/dispatch-test"
"$out/dispatch-test"
sha256sum "$out/dispatch.o"
