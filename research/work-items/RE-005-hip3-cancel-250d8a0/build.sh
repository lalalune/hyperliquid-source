#!/usr/bin/env bash
set -euo pipefail
out=${1:?fresh directory under work}
# Keep exactly the vector packet's offline lock and shared growth instances.
bash research/work-items/RE-005-cancel-content-25089b0/build.sh "$out"
cp "$(dirname "$0")/driver.rs" "$out/variant.rs"
target=x86_64-unknown-linux-gnu
base=$out/deps
d="$base/$target/release/deps"
for mode in generic direct_flag; do
    o="$out/$mode"
    mkdir "$o"
    args=(--edition=2021 --target "$target" --remap-path-prefix="$PWD=." --remap-path-prefix="$out=probe"
        -Ldependency="$d" -Ldependency="$base/release/deps" -Copt-level=3 -Coverflow-checks=on --out-dir "$o"
        -Ccodegen-units=4 --cfg "$mode")
    for name in serde_json rmp_serde rmp num_traits byteorder tikv_jemallocator; do
        libs=("$d"/lib"$name"-*.rlib)
        test "${#libs[@]}" = 1 && test -f "${libs[0]}"
        args+=(--extern "$name=${libs[0]}")
    done
    rustc +1.95.0 -Clto=thin -Csave-temps -Cllvm-args=-threads=3 --crate-name pair \
        --extern "serde=$out/both/serde/libserde.rlib" "${args[@]}" "$out/variant.rs"
    echo "$mode"
    nm -S -C --radix=d "$o/pair" | grep 'ContentSerializer.*serialize_newtype_variant'
done
