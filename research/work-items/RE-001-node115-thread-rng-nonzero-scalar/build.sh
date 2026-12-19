#!/usr/bin/env bash
# Rebuild elliptic-curve's NonZeroScalar::<Secp256k1>::random::<ThreadRng> (node #115 FDE 0x273fe80) with rustc 1.95.0.
# Usage: build.sh OUT DEPS [PROBE_CODEGEN_UNITS [PROBE_RELOCATION_MODEL [SOURCE]]]
# DEPS is the release/deps directory of the locked offline cargo build of this packet's Cargo.toml
# (k256 0.13.4, elliptic-curve 0.13.8, rand 0.8.5, rand_core 0.6.4, subtle 2.6.1).
# The default of 16 codegen units for the probe crate is the matching build (validation.txt).
set -eu
p=research/work-items/RE-001-node115-thread-rng-nonzero-scalar
out=$1
d=$2
units=${3:-16}
model=${4:-pie}
source=${5:-$p/nonzero.rs}
mkdir -p "$out"
flags=(--remap-path-prefix "$out=nonzero" --edition=2021 -C opt-level=3 -C overflow-checks=yes
       -C save-temps --out-dir "$out" -L "dependency=$d" -L "dependency=$out")
rustc +1.95.0 --crate-name nonzero "${flags[@]}" -C codegen-units="$units" --crate-type rlib \
    -C embed-bitcode=yes -C relocation-model="$model" --extern "rand=$(echo "$d"/librand-*.rlib)" \
    --extern "k256=$(echo "$d"/libk256-*.rlib)" "$source"
rustc +1.95.0 --crate-name park "${flags[@]}" -C codegen-units=16 -C lto=thin -C relocation-model=pie \
    --extern "nonzero=$out/libnonzero.rlib" "$p/main.rs"
find "$out" -name '*.bc' -delete
