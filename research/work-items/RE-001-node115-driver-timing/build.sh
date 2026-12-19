#!/bin/bash
# MIT. Reuse the locked #115 reader's base and global allocator.
set -eu
out=$1
deps=$2
p=$(dirname "$0")
h=research/work-items/RE-012-node115-file-mod-time-tracker/harness
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --locked --offline --release -j2 \
    --manifest-path "$h/Cargo.toml" --features serde_json/unbounded_depth --target-dir "$deps/reader"
lib=$deps/reader/release/deps
jem=("$lib"/libtikv_jemallocator-*.rlib)
base=("$lib"/libnode115_base-*.rlib)
test "${#jem[@]}" = 1
test "${#base[@]}" = 1
for units in 2 1; do
    mkdir -p "$out/$units"
    rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes -Clto=thin -Csave-temps \
        --crate-type=cdylib -Ccodegen-units="$units" --out-dir "$out/$units" \
        --extern "tikv_jemallocator=${jem[0]}" --extern "node115_base=${base[0]}" \
        -L "dependency=$lib" "$p/timing.rs"
done
