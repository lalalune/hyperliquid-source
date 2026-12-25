#!/usr/bin/env bash
# Build the probe for verify.py. Usage: build.sh OUT (an empty directory). MIT.
# DEPS=dir reuses the two cargo builds from an earlier OUT; PROBE_ROOT=dir builds a control copy.
set -eu
p=research/work-items/RE-001-node115-median-rate-bucket-run
out=$1
mkdir -p "$out/obj"
deps=${DEPS:-$out}
CARGO_TARGET_DIR="$deps/locks" cargo +1.95.0 build --release --locked -j2 \
    --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_TARGET_DIR="$deps/base" \
    cargo +1.95.0 build --release --locked -j2 --manifest-path src/node115-base/Cargo.toml
d=$deps/locks/release/deps
h=$deps/base/release/deps
o=$out/obj
flags=(--edition=2024 -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes
       -C save-temps --out-dir "$o" -L "dependency=$d" -L "dependency=$o" -L "dependency=$h")
rustc +1.95.0 --crate-name guardenv --crate-type rlib -C embed-bitcode=yes -C relocation-model=pic "${flags[@]}" \
    --extern "node115_base=$(echo "$h"/libnode115_base-*.rlib)" \
    --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" "${PROBE_ROOT:-$p}/guardenv.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin \
    --extern "guardenv=$o/libguardenv.rlib" --extern "node115_base=$(echo "$h"/libnode115_base-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "${PROBE_ROOT:-$p}/driver.rs"
