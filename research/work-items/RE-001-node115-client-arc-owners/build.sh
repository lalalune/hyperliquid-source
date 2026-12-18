#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
deps=$2
h=research/work-items/RE-012-node115-file-mod-time-tracker/harness
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --locked --offline --release -j2 \
    --manifest-path "$h/Cargo.toml" --features serde_json/unbounded_depth --target-dir "$deps/reader"
lib="$deps/reader/release/deps"
jem=("$lib"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
for mode in actual wrong; do
    mkdir -p "$out/$mode"
    rustc +1.95.0 -O --edition=2024 -Ccodegen-units=4 -Clto=thin -Csave-temps \
        -Coverflow-checks=yes --extern "tikv_jemallocator=${jem[0]}" -L "dependency=$lib" \
        --cfg "$mode" --crate-name new --crate-type=cdylib --out-dir "$out/$mode" - <"$p/owners.rs"
done
