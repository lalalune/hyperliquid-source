#!/bin/bash
set -eu
out=$1
src=src/node115-risk-spot-prune
mkdir -p "$out"
cargo +1.95.0 build --locked --offline --release -j 4 \
    --manifest-path src/node115-risk-spot-keyed-refresh/Cargo.toml \
    --target-dir work/prune/target >"$out/deps.log" 2>&1 || { tail "$out/deps.log"; exit 1; }
d=work/prune/target/release/deps
map=("$d"/libindexmap-*.rlib)
jem=("$d"/libtikv_jemallocator-*.rlib)
rayon=("$d"/librayon-*.rlib)
test "${#rayon[@]}" = 1
test "${#map[@]}" = 1
test "${#jem[@]}" = 1
args=(--edition=2021 --extern rayon="${rayon[0]}" -L dependency="$d" --extern indexmap="${map[0]}")
rustc +1.95.0 --crate-type rlib -O "$src/ext.rs" --out-dir "$out"
rustc +1.95.0 "${args[@]}" -O -Ccodegen-units=16 -Coverflow-checks=yes -Clto=thin \
    -Csave-temps --emit=obj -Cllvm-args=-locally-hot-callsite-threshold=350 \
    --extern tikv_jemallocator="${jem[0]}" --extern ext="$out/libext.rlib" \
    "$src/main.rs" --out-dir "$out"
rustc +1.95.0 "${args[@]}" --test "$src/main.rs" -o "$out/tests"
RAYON_NUM_THREADS=2 "$out/tests" --test-threads 1
