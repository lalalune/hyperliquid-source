#!/bin/sh
# Run at the repository root. Only the allocator and the local probe are compiled.
set -eu
p=$(dirname "$0")
out=${1:?provide an output directory under work/}
manifest=research/work-items/RE-002-node115-btree-once-wave2-census/harness/Cargo.toml
rustc +1.95.0 -Vv
cargo +1.95.0 build --manifest-path "$manifest" --release --locked --offline \
    -p tikv-jemallocator --target-dir "$out"
deps="$out/release/deps"
set -- "$deps"/libtikv_jemallocator-*.rlib
test "$#" -eq 1
for variant in previous layout pair; do
    mkdir "$out/$variant"
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Crelocation-model=pic \
        -Coverflow-checks=off -Ccodegen-units=16 -Clto=thin -Csave-temps \
        -L "dependency=$deps" --extern "tikv_jemallocator=$1" \
        --cfg "$variant" "$p/probe.rs" --out-dir "$out/$variant"
done
