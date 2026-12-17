#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-001-i11387-w11n27-decimal-point-probe
out="$p/.build${CGU:-1}"
mkdir -p "$out"
export OUT_DIR="$(pwd)/$out"
rustc +1.95.0 --edition=2021 src/hl-node/vendor/rust_decimal-1.36.0/build.rs -o "$out/decimal-build"
(cd src/hl-node/vendor/rust_decimal-1.36.0 && "$OUT_DIR/decimal-build")
rustc +1.95.0 --edition=2021 --crate-name num_traits --crate-type rlib --cfg 'feature="std"' --cfg has_total_cmp -O src/node-runtime/vendor/num-traits-0.2.19/src/lib.rs -o "$out/libnum_traits.rlib"
rustc +1.95.0 --edition=2018 --crate-name arrayvec --crate-type rlib -O src/hl-node/vendor/arrayvec-0.7.9/src/lib.rs -o "$out/libarrayvec.rlib"
rustc +1.95.0 --edition=2021 --crate-name rust_decimal --crate-type rlib --cfg 'feature="std"' -C opt-level=3 -C overflow-checks=yes -C codegen-units="${CGU:-1}" --extern num_traits="$out/libnum_traits.rlib" --extern arrayvec="$out/libarrayvec.rlib" src/hl-node/vendor/rust_decimal-1.36.0/src/lib.rs -o "$out/librust_decimal.rlib"
rustc +1.95.0 --edition=2021 -C opt-level=3 -L dependency="$out" --extern rust_decimal="$out/librust_decimal.rlib" "$p/probe.rs" -o "$out/probe"
"$out/probe"
