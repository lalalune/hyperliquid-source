#!/usr/bin/env bash
set -eu
base=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
d=research/work-items/RE-005-node115-domain-separator
build=work/action-wire-115/domain-proof
target=x86_64-unknown-linux-gnu
export CARGO_TARGET_DIR="$PWD/$build/target"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
rustc +1.95.0 --version
cargo +1.95.0 --version
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --manifest-path "$base/Cargo.toml" \
    -p ethers-core -p tikv-jemallocator --offline --locked --release --target "$target"
deps="$CARGO_TARGET_DIR/$target/release/deps"
ethers=("$deps"/libethers_core-*.rlib)
alloc=("$deps"/libtikv_jemallocator-*.rlib)
test "${#ethers[@]}" = 1 && test "${#alloc[@]}" = 1 || exit 1
rust=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin
      --target "$target" --extern "ethers_core=${ethers[0]}" -L "dependency=$deps"
      -L "dependency=$CARGO_TARGET_DIR/release/deps")
"${rust[@]}" "$d/upstream.rs" -o "$build/upstream"
"$build/upstream"
for i in 1 2; do
    mkdir -p "$build/$i"
    "${rust[@]}" -Csave-temps --crate-name sep --extern "tikv_jemallocator=${alloc[0]}" \
        --out-dir "$build/$i" "$d/driver.rs"
done
