#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
d=${1:-work/runtime-gossip-115}
reference="$d/state-vectors/release/deps"
lib=("$reference"/libblake3-*.rlib)
[[ ${#lib[@]} == 1 && -f ${lib[0]} ]]
# Preserve the earlier probe and limit its adaptation to the new error fields.
sed 's/Err(NodeError::L1HashMismatch)/Err(NodeError::L1HashMismatch{..})/' \
    "$p/../RE-012-node115-gossip-state-admission/probe.rs" > "$d/recheck.rs"
for n in 11 12; do
    dep="$d/build$n/release"
    abc=("$dep"/deps/libnode115_abci-*.rlib)
    [[ ${#abc[@]} == 1 ]]
    mkdir -p "$d/join$n"
    for src in "$d/recheck.rs" "$p/probe.rs"; do
        name=$(basename "$src" .rs)
        rustc +1.95.0 --edition=2024 -O -C panic=unwind \
            --extern node_runtime="$dep/libnode_runtime.rlib" -L "dependency=$dep/deps" \
            --extern "node115_abci=${abc[0]}" --extern "blake3=${lib[0]}" \
            -L "dependency=$reference" "$src" --out-dir "$d/join$n"
        "$d/join$n/$name" > "$d/join$n/$name.txt"
        wc -l "$d/join$n/$name.txt"
    done
    cmp "$d/join$n/recheck.txt" "$p/../RE-012-node115-gossip-state-admission/cases.txt"
done
cmp "$d/join11/probe.txt" "$d/join12/probe.txt"
