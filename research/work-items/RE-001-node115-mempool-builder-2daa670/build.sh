#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-mempool-builder-2daa670
m=research/work-items/RE-001-node115-mempool-map-27cb670
text=research/work-items/RE-001-node115-text-builders-2dacee0
out=$1
mkdir -p "$out"
export CARGO_TARGET_DIR="${2:-$(realpath "$out")/target}"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
if [ "$#" = 1 ]; then
    cargo +1.95.0 build --manifest-path "$m/Cargo.toml" --release --offline --locked \
        --target x86_64-unknown-linux-gnu -j5
fi
deps="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
bash "$text/build.sh" "$out/text" "$deps"
flags=(+1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes
       -Csymbol-mangling-version=v0 -L "dependency=$deps" -L "dependency=$CARGO_TARGET_DIR/release/deps"
       -L "dependency=$out/text" -Csave-temps --extern "small_map=$out/text/libsmall_map.rlib"
       )
for crate in alt_evm_decode alt_evm_primitives tikv_jemallocator; do
    files=("$deps"/lib"$crate"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$crate=${files[0]}")
done
mkdir -p "$out/link"
rustc "${flags[@]}" --crate-name=map_rows --crate-type=rlib \
    --out-dir "$out/link" -Ccodegen-units=10 "$p/rows.rs"
rustc "${flags[@]}" --crate-type=bin \
    --extern "map_rows=$out/link/libmap_rows.rlib" --out-dir "$out/link" \
    -Ccodegen-units=4 -Clto=thin "$p/retain.rs"
mkdir -p "$out/limited"
rustc "${flags[@]}" --crate-name=map_rows --crate-type=rlib -Cllvm-args=-inline-threshold=205 \
    --out-dir "$out/limited" -Ccodegen-units=10 "$p/rows.rs"
rustc "${flags[@]}" --crate-type=bin \
    --extern "map_rows=$out/limited/libmap_rows.rlib" --out-dir "$out/limited" \
    -Ccodegen-units=4 -Clto=thin -Cllvm-args=-inline-threshold=205 "$p/retain.rs"
