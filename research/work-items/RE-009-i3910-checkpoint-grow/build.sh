#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
out=${1:?new output directory}
mkdir "$out"
cp "$p/probe.rs" research/work-items/RE-009-i3910-checkpoint-rayon/record.rs "$out/"
export CARGO_TARGET_DIR=$PWD/$out/target
RUSTFLAGS=-Cembed-bitcode=yes cargo +1.95.0 build -j4 --release --offline --locked \
    -p tikv-jemallocator --manifest-path research/work-items/RE-009-node115-db-table-delete/Cargo.toml
d=$CARGO_TARGET_DIR/release/deps
rustc +1.95.0 --edition=2021 -Ccodegen-units=1 -Clto=thin -Csave-temps -Copt-level=3 \
    -Coverflow-checks=yes -L dependency="$d" --extern tikv_jemallocator="$(echo "$d"/libtikv_jemallocator-*.rlib)" \
    "$out/probe.rs" --out-dir "$out"
"$out/probe"
mkdir "$out/body"
cp "$out"/probe.probe.*.rcgu.o "$out/body/"
