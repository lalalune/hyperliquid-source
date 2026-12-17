#!/usr/bin/env bash
set -euo pipefail

base="research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1"
d="research/work-items/RE-005-i3912-tagged-arm-sub-account-spot-transfer"
build="${1:-work/i3912/tagged-arm-sub-account-spot-transfer-build}"
target="x86_64-unknown-linux-gnu"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/work/i3912/target}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"

rustc +1.95.0 --version
cargo +1.95.0 --version

RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$base/Cargo.toml" \
    -p ethers-core -p serde -p tikv-jemallocator -p rmp-serde -p rmp \
    --offline --locked --release --target "$target"

deps="$CARGO_TARGET_DIR/$target/release/deps"
hostdeps="$CARGO_TARGET_DIR/release/deps"

args=()
for name in ethers_core serde rmp_serde rmp tikv_jemallocator; do
    libs=("$deps"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done

for rep in 1 2; do
    rm -rf "$build/$rep"
    mkdir -p "$build/$rep"
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes \
        -Clto=thin -Csave-temps --target "$target" --crate-name tagged_arm_rmp \
        "${args[@]}" -L "dependency=$deps" -L "dependency=$hostdeps" \
        --out-dir "$build/$rep" "${DRIVER_SRC:-$d/driver.rs}"
    "$build/$rep/tagged_arm_rmp"
done
echo "Both offline builds and behavioral checks passed under $build/{1,2}."
