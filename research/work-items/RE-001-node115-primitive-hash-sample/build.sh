#!/usr/bin/env bash
set -euo pipefail
out=$1
probe=research/work-items/RE-002-node115-primitive-types-link/probe
mkdir -p "$out/obj"
cargo +1.95.0 build -j3 --locked --offline --manifest-path "$probe/Cargo.toml" \
    --release --target-dir "$out" -p primitive-types
d=$out/release/deps
for unit in sample control; do
    rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Clto=thin -Csave-temps \
        -Clinker=true -Ccodegen-units=8 -L "dependency=$d" --out-dir "$out/obj" \
        --extern "primitive_types=$(echo "$d"/libprimitive_types-*.rlib)" \
        --extern "rand=$(echo "$d"/librand-*.rlib)" "$(dirname "$0")/$unit.rs"
done
