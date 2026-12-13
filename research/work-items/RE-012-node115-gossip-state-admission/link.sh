#!/bin/bash
# Keep the offline reference hash out of the runtime's dependency graph.
set -euo pipefail
p=$(dirname "$0")
d=${1:-work/runtime-gossip-115}
CARGO_TARGET_DIR="$PWD/$d/state-vectors" cargo +1.95.0 build --locked --offline --release \
  --manifest-path research/work-items/RE-009-node115-abci-checkpoint-execution/vectors/Cargo.toml
reference="$d/state-vectors/release/deps"
lib=("$reference"/libblake3-*.rlib)
[[ ${#lib[@]} == 1 ]]
for n in 9 10; do
    dep="$d/build$n/release"
    mkdir -p "$d/state$n"
    rustc +1.95.0 --edition=2024 -O \
        --extern node_runtime="$dep/libnode_runtime.rlib" -L "dependency=$dep/deps" \
        --extern "blake3=${lib[0]}" -L "dependency=$reference" \
        "$p/probe.rs" --out-dir "$d/state$n"
    "$d/state$n/probe" > "$d/state$n/observed.txt"
    wc -l "$d/state$n/observed.txt"
done
