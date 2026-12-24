#!/usr/bin/env bash
set -euo pipefail
target=x86_64-unknown-linux-gnu
out=$1
mkdir "$out"
src=research/work-items/RE-012-node115-cold-quorum-closure/model
CARGO_TARGET_DIR="$out" cargo +1.95.0 build -j1 --target "$target" --offline --locked --release --manifest-path "$src/Cargo.toml" -p rayon-core -p libc
v=src/node115-risk-spot-keyed-refresh/vendor
d="$out/$target/release/deps"
flags=(--target "$target" --edition 2018 --crate-type rlib -C opt-level=3 -C overflow-checks=yes -C embed-bitcode=yes --out-dir "$d" -L "dependency=$d" --extern "libc=$(echo "$d"/liblibc-*.rlib)")
rustc +1.95.0 --crate-name tikv_jemalloc_sys --cfg prefixed "${flags[@]}" "$v"/tikv-jemalloc-sys-0.6.1*/src/lib.rs
rustc +1.95.0 --crate-name tikv_jemallocator "${flags[@]}" --extern "tikv_jemalloc_sys=$d/libtikv_jemalloc_sys.rlib" "$v"/tikv-jemallocator-0.6.0/src/lib.rs
