#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-compact-builders-2da4e70
base=research/work-items/RE-001-node115-text-builders-2dacee0
out=$1
mkdir -p "$out"
bash "$base/build.sh" "$out/text"
deps="$out/text/target/x86_64-unknown-linux-gnu/release/deps"
allocator=("$deps"/libtikv_jemallocator-*.rlib)
test "${#allocator[@]}" = 1
for units in 6 4; do
    destination="$out"
    if [ "$units" = 4 ]; then destination="$out/four"; mkdir -p "$destination"; fi
    rustc +1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes \
  -Csymbol-mangling-version=v0 --crate-type=lib --out-dir "$destination" -L "dependency=$deps" \
  --extern "tikv_jemallocator=${allocator[0]}" --crate-name=map_rows \
  --extern "small_map=$out/text/libsmall_map.rlib" --emit=obj -Ccodegen-units="$units" -Csave-temps "$p/src/rows.rs"
done

d="$out/link"
mkdir -p "$d"
flags=(+1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes
       -Csymbol-mangling-version=v0 -L "dependency=$deps" -L "dependency=$out/text" -Csave-temps)
rustc "${flags[@]}" --crate-type=rlib --out-dir "$d" --extern "tikv_jemallocator=${allocator[0]}" \
    --crate-name=map_rows --extern "small_map=$out/text/libsmall_map.rlib" -Ccodegen-units=10 "$p/src/rows.rs"
rustc "${flags[@]}" --crate-type=bin --out-dir "$d" --extern "map_rows=$d/libmap_rows.rlib" \
    -Ccodegen-units=4 -Clto=thin "$p/src/retain.rs"

d="$out/link_text"
mkdir -p "$d"
rustc "${flags[@]}" --crate-type=rlib --out-dir "$d" --extern "tikv_jemallocator=${allocator[0]}" \
    --crate-name=map_rows --extern "small_map=$out/text/libsmall_map.rlib" -Ccodegen-units=10 "$base/src/rows.rs"
rustc "${flags[@]}" --crate-type=bin --out-dir "$d" --extern "map_rows=$d/libmap_rows.rlib" \
    -Ccodegen-units=4 -Clto=thin "$p/src/retain_text.rs"
