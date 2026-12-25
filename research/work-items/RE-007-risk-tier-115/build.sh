#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Use the original, locked allocator graph. Only the new Rust tests run.
set -euo pipefail
p=$(dirname "$0")
previous=research/work-items/RE-007-risk-builtin-tier-aligned
out=${1:-$(mktemp -d work/tier-115.XXXXXXXX)}
echo "$out"
export CFLAGS=-g0
cargo +1.95.0 rustc --locked --offline --release -j 1 \
    --manifest-path src/node115-risk-spot-keyed-refresh/Cargo.toml \
    --target-dir "$out" -p tikv-jemallocator --lib -- -Cembed-bitcode=yes
deps=$out/release/deps
libs=("$deps"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1
flags=(+1.95.0 --edition=2021 -O -Coverflow-checks=yes)
rustc "${flags[@]}" --crate-type=rlib -Cembed-bitcode=yes \
    "$previous/tiers.rs" -o "$out/libtiers.rlib"
common=(-L dependency="$deps" --extern tikv_jemallocator="${libs[0]}" --extern tiers="$out/libtiers.rlib")
for build in prior a b; do
    mkdir "$out/$build"
    source=$p/margin.rs
    if [[ $build == prior ]]; then source=$previous/margin.rs; fi
    rustc "${flags[@]}" -Clto=thin -Csave-temps -Cllvm-args=-import-instr-limit=150 \
        "${common[@]}" "$source" -Clinker=true -o "$out/$build/init" -Ccodegen-units=4
done
rustc "${flags[@]}" "${common[@]}" "$p/margin.rs" --test -o "$out/rows"
"$out/rows" --test-threads=1
