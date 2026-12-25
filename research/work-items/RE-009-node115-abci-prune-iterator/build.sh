#!/bin/bash
set -euo pipefail
packet=$(dirname "$0")
deps=research/work-items/RE-009-i3923-abci-l1map-drops-wave7/abci_drops_harness
base=research/work-items/RE-011-i3917-bridge-fde-wave7/bridge_w7_harness/base_stub/src/lib.rs
out=$1
mkdir "$out"
cargo +1.95.0 build -q -j1 --release --offline --locked --manifest-path "$deps/Cargo.toml" --target-dir "$out/target"
libs="$out/target/release/deps"
alloc=("$libs"/libtikv_jemallocator-*.rlib)
test "${#alloc[@]}" = 1
rust=(rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes)
"${rust[@]}" --crate-name base_stub --crate-type=lib "$base" -o "$out/libbase_stub.rlib"
flags=(--extern base_stub="$out/libbase_stub.rlib" --extern tikv_jemallocator="${alloc[0]}" -L dependency="$libs")
"${rust[@]}" "${flags[@]}" --crate-name qprune --emit=obj -Clto=thin -Ccodegen-units=16 \
  -Cllvm-args=-inline-threshold=225 -Cllvm-args=-import-instr-limit=72 --out-dir "$out" "$packet/iterator.rs"
"${rust[@]}" "${flags[@]}" --test "$packet/iterator.rs" -o "$out/tests"
"$out/tests" --test-threads=1 --quiet
