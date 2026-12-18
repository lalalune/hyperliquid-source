#!/bin/bash
set -eu
out=$1
p=$(dirname "$0")
parent=research/work-items/RE-005-i3912-twap-custom
bash "$parent/build.sh" "$out"
d="$out/target/x86_64-unknown-linux-gnu/release/deps"
libs=("$d"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1
mkdir "$out/drops"
rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3 \
    -Ccodegen-units=16 -Cembed-bitcode=yes -Coverflow-checks=on -Clto=thin \
    -Ldependency="$d" -Ldependency="$out/target/release/deps" \
    --extern tikv_jemallocator="${libs[0]}" --extern model="$out/libmodel.rlib" \
    --out-dir "$out/drops" --crate-name node115_error_drop --crate-type staticlib \
    -Csave-temps "$p/drops.rs"
