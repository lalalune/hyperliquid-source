#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
deps=$2
reader=research/work-items/RE-012-node115-file-mod-time-tracker/harness
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --locked --offline --release -j2 \
    --manifest-path "$reader/Cargo.toml" --features serde_json/unbounded_depth --target-dir "$deps/reader"
lib="$deps/reader/release/deps"
jem=("$lib"/libtikv_jemallocator-*.rlib)
base=("$lib"/libbase-*.rlib)
test "${#base[@]}" = 1
test "${#jem[@]}" = 1
for mode in normal swapped; do
    mkdir -p "$out/$mode"
    rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes -Clto=thin -Ccodegen-units=4 \
        -Csymbol-mangling-version=v0 -Csave-temps --out-dir "$out/$mode" --cfg "$mode" \
        -L "dependency=$lib" --extern "base=${base[0]}" --extern "tikv_jemallocator=${jem[0]}" "$p/state.rs"
done
for flag in initial opposite; do
    rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes --crate-type lib --emit=obj \
        --cfg "$flag" "$p/default.rs" -o "$out/$flag.o"
done
