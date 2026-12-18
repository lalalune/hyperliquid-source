#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-wide-vote-builders-2d9a9f0
v=research/work-items/RE-001-node115-alt-vote-ordering
orders=research/work-items/RE-001-node115-spot-orders-27f5810
w=$1
mkdir -p "$w"
export CARGO_TARGET_DIR="${2:-$(realpath "$w")/target}"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
if [ "$#" = 1 ]; then
    cargo +1.95.0 build --manifest-path "$orders/Cargo.toml" --release --offline --locked \
        --target x86_64-unknown-linux-gnu -j5 --config profile.release.package.map_rows.codegen-units=4
fi
deps="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
cp "$p/src/rows.rs" "$p/src/retain.rs" "$v/src/action.rs" research/work-items/RE-001-node115-alt-vote-maps/src/l1_map.rs "$w/"
flags=(+1.95.0 --edition=2024 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0)
rustc "${flags[@]}" --crate-type=rlib --out-dir "$w" --crate-name=base_types "$v/base-types/src/lib.rs"
flags+=(-L "dependency=$deps" -L "dependency=$CARGO_TARGET_DIR/release/deps" -L "dependency=$w" -Csave-temps --extern "base_types=$w/libbase_types.rlib")
for crate in alt_state_decode tikv_jemallocator; do
    files=("$deps"/lib"$crate"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$crate=${files[0]}")
done
n=10
o=$w/$n; mkdir -p $o
rustc "${flags[@]}" --crate-name=map_rows --crate-type=rlib --out-dir "$o" -Ccodegen-units=$n "$w/rows.rs"
rustc "${flags[@]}" --crate-type=bin --out-dir "$o" --extern "map_rows=$o/libmap_rows.rlib" -Ccodegen-units=4 -Clto=thin $w/retain.rs
