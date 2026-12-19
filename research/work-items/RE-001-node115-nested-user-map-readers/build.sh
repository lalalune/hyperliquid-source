#!/bin/bash
set -eu
p=$(dirname "$0")
harness=research/work-items/RE-006-node115-orderbook-twap-writers/harness
cargo +1.95.0 build --manifest-path "$harness/Cargo.toml" --target-dir "$1" --release --locked --offline -j2
d=$1/release/deps
out=$1/custom65
mkdir -p "$out"
base=research/work-items/RE-001-node115-foundation-l1-map-serde-visitors/harness
sed -n '1,81p;107,108p' "$base/l/src/lib.rs" >"$out/keys.rs"
cat "$p/module.rs" >>"$out/keys.rs"
args=(--edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 -L "dependency=$d" --extern serde="$(echo $d/libserde-*.rlib)" --out-dir "$out")
rustc +1.95.0 "${args[@]}" --crate-name state_map_b --crate-type rlib "$base/m2/src/lib.rs"
rustc +1.95.0 "${args[@]}" --crate-type rlib --extern state_map_b="$out/libstate_map_b.rlib" "$out/keys.rs"
rustc +1.95.0 "${args[@]}" -Cllvm-args=-import-instr-limit=65 -Cllvm-args=-threads=2 -Csave-temps -Clto=thin -Clinker=true -L "dependency=$out" --extern keys="$out/libkeys.rlib" --extern rmp_serde="$(echo $d/librmp_serde-*.rlib)" --extern tikv_jemallocator="$(echo $d/libtikv_jemallocator-*.rlib)" "$p/custom.rs"
