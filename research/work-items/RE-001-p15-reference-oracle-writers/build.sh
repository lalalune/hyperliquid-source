#!/bin/bash
# Build the ReferenceOracle probe: the crates of the RE-006 twap-writers harness, then probe/replies.rs with
# rustc 1.95.0, ThinLTO, 16 codegen units (the flags of RE-001-node115-oracle-writers/build.sh).
# Usage: build.sh OUT   prints the directory that holds the optimized objects.
set -eu
p=$(dirname "$0")
harness=research/work-items/RE-006-node115-orderbook-twap-writers/harness
cargo +1.95.0 build --manifest-path "$harness/Cargo.toml" --target-dir "$1" --release --locked --offline -j"${CARGO_BUILD_JOBS:-4}" >&2
d=$1/release/deps
args=()
for lib in chrono serde rmp_serde tikv_jemallocator; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
out=$1/oracle
rm -rf "$out"
mkdir -p "$out"
cp "$p/probe/replies.rs" "$p/probe/ring.rs" "$out/"
cp research/work-items/RE-009-i3923-risk-oracle-mpcg-l1map-115/probe/base_l1map/src/lib.rs "$out/map.rs"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 \
    -Cllvm-args=-threads=4 -Csave-temps -Clto=thin -Clinker=true --out-dir "$out" -L "dependency=$d" "${args[@]}" "$out/replies.rs" >&2
echo "$out"
