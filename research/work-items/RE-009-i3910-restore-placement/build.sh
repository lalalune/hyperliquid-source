#!/bin/bash
# Compile the two locked storage probes, then build path diagnostics against
# exactly the save probe's dependencies. Never execute any linked program.
set -euo pipefail
out=$(realpath -m "${1:?fresh output directory}")
p=$(cd "$(dirname "$0")" && pwd)
mkdir "$out"
export CARGO_BUILD_JOBS=1 RUSTFLAGS="-C save-temps"
probe() {
    local src=$1 bin=$2 units=$3 child=$4
    local d="$out/$bin-target/release" tag
    cargo +1.95.0 rustc --locked --offline --release \
        --manifest-path "research/work-items/RE-009-node115-$src/Cargo.toml" \
        --target-dir "$out/$bin-target" --bin "$bin" -- -Ccodegen-units="$units"
    tag=$(find "$d/deps" -name "${bin//-/_}-*" -samefile "$d/$bin" -printf '%f\n')
    mkdir "$out/$child"
    cp "$d/deps/$tag"."${bin//-/_}"*.rcgu.o "$out/$child/"
}
probe restore-mode-dispatch copy-evm 16 copy16
probe restore-mode-dispatch copy-evm 2 copy2
probe checkpoint-savep save-height 16 save
d="$out/save-height-target/release/deps"
mkdir "$out/json"
cp "$p/load.rs" "$out/load.rs"
cd "$out"
rustc +1.95.0 --edition=2024 --crate-name load -Copt-level=3 -Coverflow-checks=yes \
    -Clto=thin -Ccodegen-units=16 -Csave-temps -L dependency="$d" \
    --extern anyhow="$(echo "$d"/libanyhow-*.rlib)" \
    --extern serde_json="$(echo "$d"/libserde_json-*.rlib)" \
    --extern tikv_jemallocator="$(echo "$d"/libtikv_jemallocator-*.rlib)" \
    --out-dir json load.rs
