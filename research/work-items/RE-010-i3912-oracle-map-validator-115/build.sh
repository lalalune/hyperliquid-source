#!/bin/bash
set -euo pipefail
out=$1
test ! -e "$out"
mkdir -p "$out"/objects
src=$(dirname "$0")
export RUSTC="$(rustup which --toolchain 1.95.0 rustc)"
CARGO_HOME="$PWD/$out/empty" cargo +1.95.0 build --release --offline --locked -j2 -p tikv-jemallocator \
    --manifest-path research/work-items/RE-005-node115-delayed-action-rmp-writers/harness/Cargo.toml \
    --target x86_64-unknown-linux-gnu --target-dir "$out/deps" \
    --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-link-lib=["c"]' \
    --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]'
cargo +1.95.0 build --release --offline --locked -j2 -p fee_decimal \
    --manifest-path research/work-items/RE-004-i3913-a-trial-rates/Cargo.toml \
    --target x86_64-unknown-linux-gnu --target-dir "$out/deps"
dep=$out/deps/x86_64-unknown-linux-gnu/release/deps
files=("$dep"/libtikv_jemallocator-*.rlib)
test "${#files[@]}" = 1
decimal=("$dep"/librust_decimal-*.rlib)
test "${#decimal[@]}" = 1
r=("$RUSTC" -L "dependency=$dep" --extern "rust_decimal=${decimal[0]}" --edition=2021 -O -Coverflow-checks=yes --out-dir "$out/objects")
"${r[@]}" --crate-name base --crate-type rlib "$src/../RE-004-node115-perp-spot-links-action/harness/base/src/lib.rs"
"${r[@]}" --crate-type rlib -Ccodegen-units=16 --remap-path-prefix "$src/../RE-004-i3908-b2-asset-lookups/harness/l1=l1" \
    --remap-path-prefix "$src/../RE-004-i3908-p02p-perp-price-candidate/l1=l1" "$src/err.rs"
"${r[@]}" --crate-type rlib --extern "err=$out/objects/liberr.rlib" "$src/px.rs"
"${r[@]}" --crate-name probe -Ccodegen-units=16 -Clto=thin -Csave-temps -Clinker=true \
    -L "dependency=$dep" -L "$out/objects" --extern "tikv_jemallocator=${files[0]}" \
    --extern "err=$out/objects/liberr.rlib" --extern "px=$out/objects/libpx.rlib" \
    --extern "base=$out/objects/libbase.rlib" "$src/app.rs"

# Separate test compilation. Add the constructor only in the test copy.
mkdir "$out/tests"
cat "$src/../RE-004-node115-perp-spot-links-action/harness/base/src/lib.rs" > "$out/tests/base.rs"
cat >> "$out/tests/base.rs" <<'RS'
pub fn ring<K,V>(rows: Vec<(K,V)>) -> L1Map<K,V> {
    L1Map { store: Store::Small(rows.into()) }
}
RS
t=("$RUSTC" --edition=2021 -O -Coverflow-checks=yes -L "dependency=$dep" -L "$out/tests"
   --extern "rust_decimal=${decimal[0]}" --out-dir "$out/tests")
"${t[@]}" --crate-type rlib "$out/tests/base.rs"
"${t[@]}" --crate-type rlib --cfg probe_test "$src/err.rs"
"${t[@]}" --crate-type rlib --extern "err=$out/tests/liberr.rlib" "$src/px.rs"
"${t[@]}" --test --extern "err=$out/tests/liberr.rlib" --extern "px=$out/tests/libpx.rlib" \
    --extern "base=$out/tests/libbase.rlib" "$src/app.rs"
"$out/tests/app"
