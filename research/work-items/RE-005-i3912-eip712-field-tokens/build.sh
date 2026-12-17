#!/usr/bin/env bash
set -euo pipefail
base=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
d=research/work-items/RE-005-i3912-eip712-field-tokens
build="${1:-work/i3912/eip712-field-tokens-build}"
target=x86_64-unknown-linux-gnu
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/work/i3912/eip712-target}"
rustc +1.95.0 --version
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --manifest-path "$base/Cargo.toml" \
    -p ethers-core -p tikv-jemallocator -p bytes --offline --locked --release --target "$target" 2>&1 | tail -1
deps="$CARGO_TARGET_DIR/$target/release/deps"; hostdeps="$CARGO_TARGET_DIR/release/deps"
args=()
for name in ethers_core tikv_jemallocator bytes; do
    libs=("$deps"/lib"$name"-*.rlib); test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
rust=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target")
for rep in ${REPS:-1 2}; do
    rm -rf "$build/$rep"; mkdir -p "$build/$rep"
    "${rust[@]}" -Ccodegen-units=8 -Cembed-bitcode=yes --crate-name fields --crate-type rlib "${args[@]}" \
        -L "dependency=$deps" -L "dependency=$hostdeps" --out-dir "$build/$rep" "${FIELDS_SRC:-$d/fields.rs}"
    "${rust[@]}" -Clto=thin -Csave-temps --crate-name tokdrv "${args[@]}" --extern "fields=$build/$rep/libfields.rlib" \
        -L "dependency=$build/$rep" -L "dependency=$deps" -L "dependency=$hostdeps" --out-dir "$build/$rep" "${DRIVER_SRC:-$d/driver.rs}"
    "$build/$rep/tokdrv"
done
echo "offline builds ran under $build"
