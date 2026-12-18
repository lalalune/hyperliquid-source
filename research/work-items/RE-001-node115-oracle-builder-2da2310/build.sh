#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-oracle-builder-2da2310
orders=research/work-items/RE-001-node115-spot-orders-27f5810
text=research/work-items/RE-001-node115-text-builders-2dacee0
compact=research/work-items/RE-001-node115-compact-builders-2da4e70
users=research/work-items/RE-001-node115-user-builders-2da0720
out=$1
mkdir -p "$out/link"
export CARGO_TARGET_DIR="${2:-$(realpath "$out")/target}"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
if [ "$#" = 1 ]; then
    cargo +1.95.0 build --manifest-path "$orders/Cargo.toml" --release --offline --locked \
        --target x86_64-unknown-linux-gnu -j5 --config profile.release.package.map_rows.codegen-units=4
fi
deps="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
bash "$text/build.sh" "$out/text" "$deps"
cat "$compact/src/rows.rs" "$users/src/users.rs" "$p/src/change.rs" >"$out/rows.rs"
flags=(+1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes
       -Csymbol-mangling-version=v0 -L "dependency=$deps" -L "dependency=$CARGO_TARGET_DIR/release/deps"
       -L "dependency=$out/text" -Csave-temps --extern "small_map=$out/text/libsmall_map.rlib")
for crate in alt_state_decode tikv_jemallocator; do
    files=("$deps"/lib"$crate"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$crate=${files[0]}")
done
rustc "${flags[@]}" --crate-name=map_rows --crate-type=lib --emit=obj --out-dir "$out" -Ccodegen-units=4 "$out/rows.rs"
rustc "${flags[@]}" --crate-name=map_rows --crate-type=rlib --out-dir "$out/link" -Ccodegen-units=10 "$out/rows.rs"
rustc "${flags[@]}" --crate-type=bin --out-dir "$out/link" --extern "map_rows=$out/link/libmap_rows.rlib" \
    -Ccodegen-units=4 -Clto=thin "$p/src/retain.rs"
mkdir -p "$out/drop"
cat "$compact/src/rows.rs" "$p/src/change.rs" >"$out/drop/rows.rs"
rustc "${flags[@]}" --crate-name=map_rows --crate-type=lib --emit=obj --out-dir "$out/drop" \
    -Ccodegen-units=6 "$out/drop/rows.rs"
