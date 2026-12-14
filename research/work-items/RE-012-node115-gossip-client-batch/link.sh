#!/bin/bash
set -euo pipefail
d=${1:-work/runtime-gossip-115}
for n in 29 30; do
    dep="$d/build$n/release"
    net=("$dep"/deps/libnet_utils-*.rlib)
    cert=("$dep"/deps/libnode115_certificate_caller-*.rlib)
    nested=("$dep"/deps/libnode115_nested_certificate_decision-*.rlib)
    [[ ${#cert[@]} == 1 && ${#net[@]} == 1 && ${#nested[@]} == 1 ]]
    for test in gossip_batch gossip_rpc gossip_candidates; do
        rustc +1.95.0 --test --edition=2024 -O -C panic=unwind \
            --extern "node_runtime=$dep/libnode_runtime.rlib" -L "dependency=$dep/deps" \
            --extern "node115_certificate_caller=${cert[0]}" --extern "net_utils=${net[0]}" \
            --extern "node115_nested_certificate_decision=${nested[0]}" \
            "src/node-runtime/tests/$test.rs" -o "$d/$test$n"
        "$d/$test$n" --test-threads=1
    done
done
