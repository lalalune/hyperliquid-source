#!/usr/bin/env bash
# Unlinked Rust objects only. The native allocator is not built or run.
set -eu
p=$(dirname "$0")
out=$1
deps=$2/x86_64-unknown-linux-gnu/release/deps
source=${3:-src/node115-base/src/l1_map.rs}
libc=("$deps"/liblibc-*.rlib)
test "${#libc[@]}" = 1
vendor=src/node115-risk-spot-keyed-refresh/vendor
mkdir -p "$out"/{history,cache}
cp "$source" "$out/l1_map.rs"
cp "$p/cache.rs" "$out"
cp research/work-items/RE-009-node115-abci-history-pop-first/probe/src/main.rs "$out"
opts=(--target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes)
rlib=("${opts[@]}" --edition=2018 --crate-type=rlib --extern "libc=${libc[0]}" --out-dir "$out")
rustc +1.95.0 "${rlib[@]}" --crate-name tikv_jemalloc_sys --cfg prefixed "$vendor"/tikv-jemalloc-sys-0.6.1*/src/lib.rs
rustc +1.95.0 "${rlib[@]}" --crate-name tikv_jemallocator --extern "tikv_jemalloc_sys=$out/libtikv_jemalloc_sys.rlib" "$vendor/tikv-jemallocator-0.6.0/src/lib.rs"
probe=("${opts[@]}" --edition=2024 -Ccodegen-units=16 --crate-name probe --emit=obj)
rustc +1.95.0 "${probe[@]}" --crate-type=bin --out-dir "$out/history" "$out/main.rs"
rustc +1.95.0 "${probe[@]}" --crate-type=lib -Cllvm-args=-inline-threshold=305 \
  -L "dependency=$deps" -L "dependency=$out" --extern "tikv_jemallocator=$out/libtikv_jemallocator.rlib" \
  --out-dir "$out/cache" "$out/cache.rs"
