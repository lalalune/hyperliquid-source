#!/bin/bash
set -eu
p=$(dirname "$0")
harness=research/work-items/RE-007-node115-dex-registry-identity-batch-4/harness
mkdir -p "$1"
r=$(realpath "$1")
cp -RT "$harness" "$r/harness"
cp -RT src/node-runtime/vendor/rmp-0.8.15 "$r/rmp-0.8.15"
sed -i -e 's|../../../../src/node-runtime/vendor/rmp-0.8.15|../rmp-0.8.15|' -e "s|../../../../src/|$PWD/src/|g" "$r/harness/Cargo.toml"
sed -i '/^fn write_marker/i #[inline]' "$r/rmp-0.8.15/src/encode/mod.rs"
harness="$r/harness"
cargo +1.95.0 build --manifest-path "$harness/Cargo.toml" --target-dir "$1" --release --locked --offline -j4
d=$1/release/deps
args=()
for lib in chrono serde_json serde rmp_serde tikv_jemallocator; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
out=$1/epoch
mkdir -p "$out"
cp "$p/replies.rs" "$out/"
cp research/work-items/RE-009-i3923-risk-oracle-mpcg-l1map-115/probe/base_l1map/src/lib.rs "$out/map.rs"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 \
    -Cllvm-args=-threads=4 -Csave-temps -Clto=thin -Clinker=true --out-dir "$out" -L "dependency=$d" "${args[@]}" "$out/replies.rs"
