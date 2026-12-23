#!/usr/bin/env bash
set -euo pipefail
out=${1:?fresh output directory in work}
src=$(dirname "$0")/driver.rs
mkdir "$out"
m=research/work-items/RE-010-alt-action-deserializers/harness/Cargo.toml
target=x86_64-unknown-linux-gnu
rustc +1.95.0 --version
sha256sum "${m%/*}/Cargo.lock" "$src"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=." \
  cargo +1.95.0 build --jobs 4 --target-dir "$out/deps" --target "$target" --offline --locked \
  --release --manifest-path "$m" -p serde -p serde_json -p rmp -p rmp-serde -p tikv-jemallocator > "$out/build.log" 2>&1
d="$out/deps/$target/release/deps"
base=$out/deps
cp "$src" "$out/"
o="$out/shared"
mkdir "$o"
mkdir "$o/serde"
cp -r src/node-runtime/vendor/serde-1.0.229/src "$o/serde/"
sed -i "6s/^use /pub use /" "$o/serde/src/private/ser.rs"
sed -i "809i\        #[inline(always)]" "$o/serde/src/private/ser.rs"
sed -i "662i\        #[inline(always)]" "$o/serde/src/private/ser.rs"
export OUT_DIR=$(realpath "$base"/x86_64-unknown-linux-gnu/release/build/serde-*/out)
rustc +1.95.0 --crate-name serde --edition=2021 -Cmetadata=action92 -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=yes --target x86_64-unknown-linux-gnu --crate-type lib --remap-path-prefix="$o=probe" --out-dir "$o/serde" "$o/serde/src/lib.rs" --cfg 'feature="derive"' --cfg 'feature="serde_derive"' --cfg 'feature="std"' --extern serde_core=$(echo "$d"/libserde_core-*.rlib) --extern serde_derive=$(echo "$base"/release/deps/libserde_derive-*.so) -L "dependency=$d" -L "dependency=$base/release/deps" -Cllvm-args=-threads=3
for mode in iter explicit; do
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
        --extern "serde=$out/shared/serde/libserde.rlib" "${args[@]}" "$out/driver.rs"
    echo "$mode"
    nm -S -C --radix=d "$o/pair" | grep 'ContentSerializer.*serialize_newtype_struct'
done
