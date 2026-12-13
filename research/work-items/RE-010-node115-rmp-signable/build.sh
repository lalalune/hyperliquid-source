#!/usr/bin/env bash
set -eu
base=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
d=research/work-items/RE-010-node115-rmp-signable
build=work/action-wire-115/rmp-proof
target=x86_64-unknown-linux-gnu
export CARGO_TARGET_DIR="$PWD/work/action-wire-115/domain-proof/target"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
rustc +1.95.0 --version
cargo +1.95.0 --version
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --manifest-path "$base/Cargo.toml" \
    -p ethers-core -p serde -p tikv-jemallocator -p rmp-serde --offline --locked --release --target "$target"
deps="$CARGO_TARGET_DIR/$target/release/deps"
args=()
for name in ethers_core serde rmp_serde tikv_jemallocator; do
    lib=("$deps"/lib"$name"-*.rlib)
    test "${#lib[@]}" = 1
    args+=(--extern "$name=${lib[0]}")
done
for i in 1 2; do
    mkdir -p "$build/$i"
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps \
        --target "$target" --crate-name signing "${args[@]}" -L "dependency=$deps" \
        -L "dependency=$CARGO_TARGET_DIR/release/deps" --out-dir "$build/$i" "$d/driver.rs"
done
