#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-user-builders-2da0720
compact=research/work-items/RE-001-node115-compact-builders-2da4e70
base=research/work-items/RE-001-node115-text-builders-2dacee0
out=$1
mkdir -p "$out"
bash "$base/build.sh" "$out/text"
deps="$out/text/target/x86_64-unknown-linux-gnu/release/deps"
allocator=("$deps"/libtikv_jemallocator-*.rlib)
test "${#allocator[@]}" = 1
cat "$compact/src/rows.rs" "$p/src/users.rs" >"$out/rows.rs"
flags=(+1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes
       -Csymbol-mangling-version=v0 -L "dependency=$deps" -L "dependency=$out/text" -Csave-temps)
rows=(--crate-name=map_rows --extern "tikv_jemallocator=${allocator[0]}" --extern "small_map=$out/text/libsmall_map.rlib")
rustc "${flags[@]}" "${rows[@]}" --crate-type=lib --out-dir "$out" --emit=obj -Ccodegen-units=6 "$out/rows.rs"
mkdir -p "$out/link"
rustc "${flags[@]}" "${rows[@]}" --crate-type=rlib --out-dir "$out/link" -Ccodegen-units=10 "$out/rows.rs"
rustc "${flags[@]}" --crate-type=bin --out-dir "$out/link" --extern "map_rows=$out/link/libmap_rows.rlib" \
    -Ccodegen-units=4 -Clto=thin "$p/src/retain.rs"
