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
args=()
for name in serde rmp rmp_serde tikv_jemallocator; do
    libs=("$d"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
for mode in writer control; do
    mkdir "$out/$mode"
    flags=()
    if [[ $mode == control ]]; then flags+=(--cfg control); fi
    rustc +1.95.0 --edition=2021 --target "$target" --remap-path-prefix="$PWD=." \
        -Ldependency="$d" -Ldependency="$out/deps/release/deps" -Copt-level=3 -Coverflow-checks=on \
        --out-dir "$out/$mode" -Ccodegen-units=1 -Cllvm-args=-inline-threshold=150 -Clto=thin -Csave-temps -Cllvm-args=-threads=3 \
        --crate-name liquidate_rmp "${args[@]}" "${flags[@]}" "$src"
done
