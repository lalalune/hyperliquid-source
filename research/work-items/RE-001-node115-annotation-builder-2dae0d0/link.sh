#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-annotation-builder-2dae0d0
compact=research/work-items/RE-001-node115-compact-builders-2da4e70
deps=$1/x86_64-unknown-linux-gnu/release/deps
out="$1-link"
mkdir -p "$out"
cat "$compact/src/rows.rs" "$p/row.rs" >"$out/rows.rs"
flags=(+1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes
       -Csymbol-mangling-version=v0 -L "dependency=$deps" -L "dependency=$1/release/deps" -Csave-temps)
for crate in alt_state_decode tikv_jemallocator small_map;do
    files=("$deps"/lib"$crate"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$crate=${files[0]}")
done
rustc "${flags[@]}" --crate-name=map_rows --crate-type=rlib --out-dir "$out" -Ccodegen-units=10 "$out/rows.rs"
rustc "${flags[@]}" --crate-type=bin --out-dir "$out" --extern "map_rows=$out/libmap_rows.rlib" \
    -Ccodegen-units=4 -Clto=thin "$p/retain.rs"
