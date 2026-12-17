#!/bin/bash
set -eu
# Use the dependencies built by the occurrences packet. Adapt only table
# providers, poison handling and observe visibility for the comparison.
deps=$1
out=$2
packet=research/work-items/RE-001-node115-foundation-lock-names
mkdir -p "$out"
sed -e 's/use std::collections::HashMap;/use rustc_hash::FxHashMap as HashMap;/' \
    -e 's/use std::sync::{LazyLock, RwLock};/use std::sync::LazyLock; use parking_lot::RwLock;/' \
    -e 's/HashMap::new()/HashMap::default()/g' \
    -e 's/\.unwrap_or_else(|e| e.into_inner())//g' \
    -e 's/^fn observe(/pub fn observe(/' \
    src/node115-base/src/lock_id.rs > "$out/lock_id.rs"
src=$(realpath --relative-to="$out" src)
sed "s|../../../src/|$src/|g" "$packet/lib.rs" > "$out/lib.rs"
echo 'fn main() { rate::retain(); }' > "$out/driver.rs"
flags=(--edition=2024 -C opt-level=3 -C codegen-units=1 -C overflow-checks=yes -C save-temps --out-dir "$out" -L "dependency=$deps")
rustc +1.95.0 --crate-name rate --crate-type rlib "${flags[@]}" -C embed-bitcode=yes -C relocation-model=pic \
    --extern "parking_lot=$(echo "$deps"/libparking_lot-*.rlib)" \
    --extern "rustc_hash=$(echo "$deps"/librustc_hash-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib)" "$out/lib.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin --extern "rate=$out/librate.rlib" "$out/driver.rs"
