#!/bin/bash
set -euo pipefail
d=${1:-work/runtime-gossip-115}
for n in 15 16; do
    dep="$d/build$n/release"
    net=("$dep"/deps/libnet_utils-*.rlib)
    nested=("$dep"/deps/libnode115_nested_certificate_decision-*.rlib)
    [[ ${#net[@]} == 1 && ${#nested[@]} == 1 ]]
    rustc +1.95.0 --test --edition=2024 -O -C panic=unwind \
        --extern "node_runtime=$dep/libnode_runtime.rlib" -L "dependency=$dep/deps" \
        --extern "net_utils=${net[0]}" --extern "node115_nested_certificate_decision=${nested[0]}" \
        src/node-runtime/tests/gossip_signatures.rs -o "$d/signers$n"
    "$d/signers$n" --test-threads=1
done
