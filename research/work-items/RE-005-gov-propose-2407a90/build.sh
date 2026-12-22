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
for profile in borrowed single owned explicit; do
o=$out/$profile
flags=()
if [[ $profile == explicit ]]; then flags+=(-Cllvm-args=-cold-callsite-rel-freq=1); fi
if [[ $profile == single ]]; then flags+=(--cfg borrowed); fi
mkdir "$o"
mkdir "$o/serde"
cp -r src/node-runtime/vendor/serde-1.0.229/src "$o/serde/"
sed -i '288i\    #[inline(always)]' "$o/serde/src/private/ser.rs"
sed -i '29i\    core::hint::black_box(T::serialize::<TaggedSerializer<S>> as fn(&T, TaggedSerializer<S>) -> _);' "$o/serde/src/private/ser.rs"
export OUT_DIR=$(realpath "$base"/x86_64-unknown-linux-gnu/release/build/serde-*/out)
rustc +1.95.0 --crate-name serde --edition=2021 -Cmetadata=action91 -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=yes --target x86_64-unknown-linux-gnu --crate-type lib --remap-path-prefix="$o=probe" --out-dir "$o/serde" "$o/serde/src/lib.rs" --cfg 'feature="derive"' --cfg 'feature="serde_derive"' --cfg 'feature="std"' --extern serde_core=$(echo "$d"/libserde_core-*.rlib) --extern serde_derive=$(echo "$base"/release/deps/libserde_derive-*.so) -L "dependency=$d" -L "dependency=$base/release/deps" -Cllvm-args=-threads=3

args=(--extern "serde=$o/serde/libserde.rlib" -Ldependency="$o/serde")
for name in num_traits byteorder tikv_jemallocator; do
    libs=("$d"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
cp -r src/node-runtime/vendor/rmp-serde-1.3.0/src "$o/"
cp src/node-runtime/vendor/rmp-serde-1.3.0/README.md "$o/"
sed -i '740i\    #[inline(always)]' "$o/src/encode.rs"
args+=(--edition=2021 --target x86_64-unknown-linux-gnu --remap-path-prefix="$PWD=." --remap-path-prefix="$o=probe" -Ldependency="$d" -Ldependency="$base/release/deps" -Copt-level=3 -Coverflow-checks=on --out-dir "$o" -Ccodegen-units=16)
args+=(--extern rmp=$(echo "$d"/librmp-*.rlib))
rustc +1.95.0 --crate-name rmp_serde --crate-type rlib "${args[@]}" "$o/src/lib.rs" 2>"$o/lib.log" || { head "$o/lib.log";exit 1; }
head -53 src/node115-alt-trading-action-serialize/src/hex.rs > "$o/hex.rs"
if [[ $profile != owned && $profile != explicit ]]; then sed -i '40i\#[inline(always)]' "$o/hex.rs"; fi
rustc +1.95.0 --crate-name hex --crate-type rlib "${args[@]}" "$o/hex.rs"
args+=(--extern "hex=$o/libhex.rlib")
rustc +1.95.0 -Clto=thin --cfg "$profile" "${flags[@]}" -Csave-temps -Cllvm-args=-threads=3 --crate-name gov_propose "${args[@]}" --extern rmp_serde="$o/librmp_serde.rlib" "$src" 2>"$o.log" || { tail "$o.log"; exit 1; }
done
