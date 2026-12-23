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
  cargo +1.95.0 build --jobs 3 --target-dir "$out/deps" --target "$target" --offline --locked \
  --release --manifest-path "$m" -p serde -p serde_json -p tikv-jemallocator > "$out/build.log" 2>&1
d="$out/deps/$target/release/deps"
base=$out/deps
cp "$src" "$out/"
for mode in both bare; do
    o="$out/$mode"
    mkdir "$o"
    args=(--edition=2021 --target "$target" --remap-path-prefix="$PWD=." --remap-path-prefix="$out=probe"
        -Ldependency="$d" -Ldependency="$base/release/deps" -Copt-level=3 -Coverflow-checks=on --out-dir "$o"
        -Ccodegen-units=3 --cfg "$mode")
    for name in serde serde_json tikv_jemallocator; do
        libs=("$d"/lib"$name"-*.rlib)
        test "${#libs[@]}" = 1 && test -f "${libs[0]}"
        args+=(--extern "$name=${libs[0]}")
    done
    rustc +1.95.0 -Clto=thin -Csave-temps -Cllvm-args=-threads=2 --crate-name pair "${args[@]}" "$out/driver.rs"
done
