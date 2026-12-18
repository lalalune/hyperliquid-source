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
for n in 3 4; do
    extra=()
    if test "$n" = 4; then extra=(--cfg wide -Csymbol-mangling-version=v0); fi
    mkdir -p "$out/$n"
    rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes -Clto=thin -Ccodegen-units="$n" \
        -Csave-temps --crate-type=cdylib -Cllvm-args=-inline-threshold=225 "${extra[@]}" \
        --out-dir "$out/$n" -L "dependency=$lib" --extern "base=${base[0]}" \
        --extern "tikv_jemallocator=${jem[0]}" "$p/map.rs"
done
