#!/usr/bin/env bash
set -euo pipefail
base=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
d=research/work-items/RE-005-i3912-eip712-struct-hash-fields
chain=research/work-items/RE-010-node115-action-struct-hash/chain.rs
build="${1:-work/i3912/eip712-struct-hash-fields-build}"
target=x86_64-unknown-linux-gnu
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/work/i3912/eip712-target}"
rustc +1.95.0 --version
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --manifest-path "$base/Cargo.toml" \
    -p ethers-core -p tikv-jemallocator -p bytes --offline --locked --release --target "$target" 2>&1 | tail -1
deps="$CARGO_TARGET_DIR/$target/release/deps"; hostdeps="$CARGO_TARGET_DIR/release/deps"
args=()
for name in ethers_core tikv_jemallocator bytes; do
    libs=("$deps"/lib"$name"-*.rlib); test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
rust=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target")
for rep in 1 2; do
    rm -rf "$build/$rep"; mkdir -p "$build/$rep"
    "${rust[@]}" -Ccodegen-units=8 -Cembed-bitcode=yes --crate-name network --crate-type rlib \
        --out-dir "$build/$rep" "$chain"
    "${rust[@]}" -Ccodegen-units=8 -Cembed-bitcode=yes --crate-name fields --crate-type rlib "${args[@]}" \
        -L "dependency=$deps" -L "dependency=$hostdeps" --out-dir "$build/$rep" "$d/fields.rs"
    "${rust[@]}" -Ccodegen-units=8 -Cembed-bitcode=yes --extern "network=$build/$rep/libnetwork.rlib" --extern "fields=$build/$rep/libfields.rlib" --crate-name typed --crate-type rlib "${args[@]}" \
        -L "dependency=$build/$rep" -L "dependency=$deps" -L "dependency=$hostdeps" --out-dir "$build/$rep" "${TYPED_SRC:-$d/typed.rs}"
    "${rust[@]}" -Clto=thin -Csave-temps --crate-name e712drv "${args[@]}" --extern "typed=$build/$rep/libtyped.rlib" --extern "network=$build/$rep/libnetwork.rlib" --extern "fields=$build/$rep/libfields.rlib" \
        -L "dependency=$build/$rep" -L "dependency=$deps" -L "dependency=$hostdeps" --out-dir "$build/$rep" "${DRIVER_SRC:-$d/driver.rs}"
    "$build/$rep/e712drv" > "$build/$rep/hashes.txt"
    wc -l < "$build/$rep/hashes.txt"
done
echo "Both offline builds ran under $build/{1,2}."
