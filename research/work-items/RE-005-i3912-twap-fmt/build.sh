#!/bin/bash
set -eu
p=research/work-items/RE-005-i3912-twap-json-drop
out=$1
bash "$p/build.sh" "$out"
# Keep the IO destructor address-taken, but let the Inner drop inline.
mkdir "$out/rmp"
sed '/pub static INNER/,+1d' "$p/drops.rs" > "$out/rmp/drops.rs"
d=$out/target/x86_64-unknown-linux-gnu/release/deps
libs=("$d"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1
rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3 \
    -Ccodegen-units=16 -Cembed-bitcode=yes -Coverflow-checks=on -Clto=thin \
    -Ldependency="$d" -Ldependency="$out/target/release/deps" \
    --extern tikv_jemallocator="${libs[0]}" --extern model="$out/libmodel.rlib" \
    --out-dir "$out/rmp" --crate-name node115_error_drop --crate-type staticlib \
    -Csave-temps "$out/rmp/drops.rs"
