#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-order-builders-2d9de90
spot=research/work-items/RE-001-node115-spot-orders-27f5810
out=$1
mkdir -p "$out/common" "$out/local"
export CARGO_TARGET_DIR="$(realpath "$out")/SpotMarket"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
if [ "$#" = 1 ]; then
    cargo +1.95.0 build --manifest-path "$spot/Cargo.toml" --release --offline --locked \
        --target x86_64-unknown-linux-gnu -j5 --config profile.release.package.map_rows.codegen-units=4
fi
deps="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
flags=(+1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes
       -Csymbol-mangling-version=v0 -L "dependency=$deps" -L "dependency=$CARGO_TARGET_DIR/release/deps" -Csave-temps)
for crate in alt_state_decode serde_json rmp_serde small_map tikv_jemallocator; do
    files=("$deps"/lib"$crate"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$crate=${files[0]}")
done
rustc "${flags[@]}" --crate-name=map_rows --crate-type=lib --emit=obj -Cllvm-args=-threads=2 \
    --out-dir "$out/local" -Ccodegen-units=5 "$p/src/orders.rs"
rustc "${flags[@]}" --crate-name=map_rows --crate-type=rlib --out-dir "$out/common" \
    -Ccodegen-units=4 "$p/src/retain.rs"
rustc "${flags[@]}" --crate-type=bin --out-dir "$out/common" --extern "map_rows=$out/common/libmap_rows.rlib" \
    --crate-name=retain -Ccodegen-units=4 -Clto=thin "$spot/src/main.rs"
mkdir -p "$out/trees"
rustc "${flags[@]}" --crate-name=map_rows --crate-type=rlib --out-dir "$out/trees" \
    -Ccodegen-units=6 "$p/src/retain.rs"
rustc "${flags[@]}" --crate-type=bin --out-dir "$out/trees" --extern "map_rows=$out/trees/libmap_rows.rlib" \
    --crate-name=retain -Ccodegen-units=4 -Clto=thin "$spot/src/main.rs"
