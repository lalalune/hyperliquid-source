#!/bin/bash
set -eu
p=$(dirname "$0")
harness=research/work-items/RE-007-node115-dex-registry-identity-batch-4/harness
cargo +1.95.0 build --manifest-path "$harness/Cargo.toml" --target-dir "$1" --release --locked --offline -j4
d=$1/release/deps
args=()
for lib in chrono serde rmp_serde tikv_jemallocator; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
out=$1/solo
mkdir -p "$out"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 \
    -Cllvm-args=-threads=4 -Csave-temps -Clto=thin -Clinker=true --out-dir "$out" -L "dependency=$d" "${args[@]}" "$p/replies.rs"
