#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-004-i3908-p02p-perp-price-candidate
deps=research/work-items/RE-004-i3913-a-trial-rates
mkdir -p work
out=$(mktemp -d work/perp-price.XXXXXXXX)
rustc +1.95.0 -vV
sha256sum "$p/perp.rs" "$p/units.rs" "$deps/Cargo.lock"
cargo +1.95.0 build --quiet --manifest-path "$deps/Cargo.toml" -p fee_decimal --locked --offline --release -j 4 --target-dir "$out/deps"
d="$out/deps/release/deps"
decimal=("$d"/librust_decimal-*.rlib)
test "${#decimal[@]}" = 1
opts=(--remap-path-prefix "$p/l1=l1" --edition 2021 -C opt-level=3 -C overflow-checks=yes -C codegen-units=16 -C llvm-args=-threads=1
      -L "dependency=$d" --extern "rust_decimal=${decimal[0]}")
for build in first second; do
    b="$out/$build"
    mkdir "$b"
    rustc +1.95.0 "${opts[@]}" --crate-type rlib "$p/units.rs" -o "$b/libunits.rlib"
    rustc +1.95.0 "${opts[@]}" --extern "units=$b/libunits.rlib" -C lto=thin -C save-temps --out-dir "$b" "$p/perp.rs"
    python3 "$p/census.py" --build "$b" "$@"
    set --
done
python3 "$p/census.py" --verify
rm -rf "$out"
