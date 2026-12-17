#!/bin/bash
set -euo pipefail
d=${1:-work/runtime-gossip-115}
for n in 27 28; do
    dep="$d/build$n/release"
    net=("$dep"/deps/libnet_utils-*.rlib)
    abc=("$dep"/deps/libnode115_abci-*.rlib)
    nested=("$dep"/deps/libnode115_nested_certificate_decision-*.rlib)
    [[ ${#abc[@]} == 1 && ${#net[@]} == 1 && ${#nested[@]} == 1 ]]
    for test in gossip_artifact_cache gossip_artifact_retry gossip_artifact_envelope gossip_signed_artifact gossip_artifact gossip_maps gossip_signatures; do
        rustc +1.95.0 --test --edition=2024 -O -C panic=unwind \
            --extern "node_runtime=$dep/libnode_runtime.rlib" -L "dependency=$dep/deps" \
            --extern "node115_abci=${abc[0]}" --extern "net_utils=${net[0]}" --extern "node115_nested_certificate_decision=${nested[0]}" \
            "src/node-runtime/tests/$test.rs" -o "$d/$test$n"
        "$d/$test$n" --test-threads=1
    done
done
