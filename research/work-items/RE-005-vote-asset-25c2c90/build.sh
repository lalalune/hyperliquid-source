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
  --release --manifest-path "$m" -p serde -p serde_json -p rmp-serde -p tikv-jemallocator > "$out/build.log" 2>&1
d="$out/deps/$target/release/deps"
base=$out/deps
dep=$d

o=$out/serde
mkdir "$o"
cp -r src/node-runtime/vendor/serde-1.0.229/src "$o/"
sed -i '368i\        #[inline(never)]' "$o/src/private/ser.rs"
cat >> "$o/src/private/ser.rs" <<'RS'
#[inline(never)]
pub fn append_content(fields: &mut Vec<Content>, value: Content) { fields.push(value) }
RS
export OUT_DIR=$(realpath "$base"/x86_64-unknown-linux-gnu/release/build/serde-*/out)
rustc +1.95.0 --crate-name serde --edition=2021 -Cmetadata=asset85 -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=yes --target x86_64-unknown-linux-gnu --crate-type lib --out-dir "$o" "$o/src/lib.rs" --cfg 'feature="derive"' --cfg 'feature="serde_derive"' --cfg 'feature="std"' --extern serde_core=$(echo "$dep"/libserde_core-*.rlib) --extern serde_derive=$(echo "$base"/release/deps/libserde_derive-*.so) -L "dependency=$dep" -L "dependency=$base/release/deps" -Cllvm-args=-threads=3

args=(--extern "serde=$o/libserde.rlib")
for name in serde_json rmp_serde tikv_jemallocator; do
    libs=("$d"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
for mode in asset control; do
    mkdir "$out/$mode"
    flags=()
    if [[ $mode == control ]]; then flags+=(--cfg control); fi
    rustc +1.95.0 --edition=2021 --target "$target" --remap-path-prefix="$PWD=." \
        -Ldependency="$d" -Ldependency="$out/deps/release/deps" -Copt-level=3 -Coverflow-checks=on \
        --out-dir "$out/$mode" -Ccodegen-units=16 -Clto=thin -Csave-temps -Cllvm-args=-threads=3 \
        --crate-name asset85 "${args[@]}" "${flags[@]}" "$src"
done
