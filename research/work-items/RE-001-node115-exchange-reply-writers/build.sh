#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
harness=research/work-items/RE-007-node115-dex-registry-identity-batch-4/harness
cargo +1.95.0 build --manifest-path "$harness/Cargo.toml" --target-dir "$out" --release --locked --offline -j4
deps=$out/release/deps
args=()
for lib in serde rmp_serde serde_json tikv_jemallocator; do
    files=("$deps"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
for limit in 50 100; do
    mkdir -p "$out/$limit"
    rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 \
        -Cllvm-args=-import-instr-limit="$limit" -Csave-temps -Clto=thin -Clinker=true \
        --out-dir "$out/$limit" -L "dependency=$deps" "${args[@]}" "$p/replies.rs"
done
