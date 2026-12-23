#!/usr/bin/env bash
set -euo pipefail
out=${1:?output directory from the SideMap packet}
target=x86_64-unknown-linux-gnu
base=$out/deps
d="$base/$target/release/deps"
cmp research/work-items/RE-005-sidemap-content-250b860/driver.rs "$out/driver.rs"
o="$out/units2"
mkdir "$o"
args=(--edition=2021 --target "$target" --remap-path-prefix="$PWD=." --remap-path-prefix="$out=probe"
    -Ldependency="$d" -Ldependency="$base/release/deps" -Copt-level=3 -Coverflow-checks=on --out-dir "$o"
    -Ccodegen-units=2 --cfg iter)
for name in serde_json rmp_serde rmp num_traits byteorder tikv_jemallocator; do
    libs=("$d"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1 && test -f "${libs[0]}"
    args+=(--extern "$name=${libs[0]}")
done
rustc +1.95.0 -Clto=thin -Csave-temps -Cllvm-args=-threads=3 --crate-name pair \
    --extern "serde=$out/shared/serde/libserde.rlib" "${args[@]}" "$out/driver.rs"
nm -S -C --radix=d "$o/pair" | grep 'ContentSerializer.*serialize_newtype_struct'
