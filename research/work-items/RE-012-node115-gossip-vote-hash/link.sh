#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
d=${1:-work/runtime-gossip-115}
reference="$d/state-vectors/release/deps"
lib=("$reference"/libblake3-*.rlib)
[[ ${#lib[@]} == 1 && -f ${lib[0]} ]]
a="$p/../RE-012-node115-gossip-state-admission"
b="$p/../RE-012-node115-gossip-joined-digest"
for n in 13 14; do
    dep="$d/build$n/release"
    abc=("$dep"/deps/libnode115_abci-*.rlib)
    rmp=("$dep"/deps/librmp_serde-*.rlib)
    [[ ${#abc[@]} == 1 && ${#rmp[@]} == 1 ]]
    out="$d/vote$n"
    mkdir -p "$out"
    # Preserve the input fixtures, replacing only the two changed APIs.
    sed -e 's/Err(NodeError::L1HashMismatch)/Err(NodeError::L1HashMismatch{..})/' \
        -e 's/|h, digest, q| {/|vote, q| { let (h, digest) = (vote.height, \&vote.l1_hash); assert_eq!(vote.message, vote_oracle(h, *digest));/' \
        "$a/probe.rs" > "$out/admission.rs"
    sed 's/|h, d, q| {/|vote, q| { let (h, d) = (vote.height, \&vote.l1_hash); assert_eq!(vote.message, vote_oracle(h, *d));/' \
        "$b/probe.rs" > "$out/join.rs"
    for src in "$out/admission.rs" "$out/join.rs"; do
        grep -q 'vote.message' "$src"
        cat "$p/oracle.rs" >> "$src"
    done
    for src in "$p/boundaries.rs" "$out/admission.rs" "$out/join.rs"; do
        name=$(basename "$src" .rs)
        rustc +1.95.0 --edition=2024 -O -C panic=unwind \
            --extern node_runtime="$dep/libnode_runtime.rlib" -L "dependency=$dep/deps" \
            --extern "node115_abci=${abc[0]}" --extern "blake3=${lib[0]}" \
            --extern "rmp_serde=${rmp[0]}" -L "dependency=$reference" "$src" --out-dir "$out"
        "$out/$name" > "$out/$name.txt"
    done
    cmp "$out/admission.txt" "$a/cases.txt"
    cmp "$out/join.txt" "$b/cases.txt"
    cat "$out/boundaries.txt"
    wc -l "$out/admission.txt" "$out/join.txt"
    python3 -B "$p/vectors.py" "$out/join"
done
