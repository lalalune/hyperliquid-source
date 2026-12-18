#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
export RUSTFLAGS=-Csave-temps CARGO_PROFILE_RELEASE_PANIC=unwind
export CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path src/net-utils/Cargo.toml \
    --features rate-files,serde_json/raw_value,serde_json/unbounded_depth --target-dir "$out/deps"
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "$here/../RE-012-i3911-a-savep/Cargo.toml" --target-dir "$out/alloc"
for kind in decoder control; do
    dir="$out/$kind"
    mkdir "$dir"
    json="$out/deps/release/deps"
    alloc="$out/alloc/release/deps"
    args=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Crelocation-model=pie
          -L dependency="$json" -L dependency="$alloc" --out-dir "$dir")
    for lib in serde serde_json; do
        libs=("$json/lib$lib-"*.rlib)
        args+=(--extern "$lib=${libs[0]}")
    done
    flags=()
    if [[ $kind == control ]]; then flags=(--cfg control); fi
    rustc +1.95.0 "${args[@]}" "${flags[@]}" --crate-type=rlib -Clinker-plugin-lto "$here/model.rs"
    jem=("$alloc/libtikv_jemallocator-"*.rlib)
    rustc +1.95.0 "${args[@]}" --extern "model=$dir/libmodel.rlib" --extern "tikv_jemallocator=${jem[0]}" \
        -Clto=thin -Cllvm-args=-threads=4 -Csave-temps "$here/driver.rs"
done
