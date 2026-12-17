#!/bin/bash
set -euo pipefail
d=${1:-work/runtime-gossip-115}
for n in 112 113; do
    dep="$d/build$n/release"
    net=("$dep"/deps/libnet_utils-*.rlib)
    json=("$dep"/deps/libserde_json-*.rlib)
    serde=("$dep"/deps/libserde-*.rlib)
    [[ ${#net[@]} == 1 && ${#serde[@]} == 1 && ${#json[@]} == 1 ]]
    for test in cli_payloads cli_results common_run_settings runtime_integration; do
        rustc +1.95.0 --test --edition=2024 -O -C panic=unwind \
            --extern "node_runtime=$dep/libnode_runtime.rlib" -L "dependency=$dep/deps" \
            --extern "net_utils=${net[0]}" --extern "serde=${serde[0]}" --extern "serde_json=${json[0]}" \
            "src/node-runtime/tests/$test.rs" -o "$d/$test$n"
        "$d/$test$n" --test-threads=1
    done
done
