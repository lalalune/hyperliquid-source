#!/bin/bash
set -euo pipefail
d=${1:-work/runtime-gossip-115}
for n in 110 111; do
    dep="$d/build$n/release"
    base=("$dep"/deps/libnode115_base-*.rlib)
    aws=("$dep"/deps/libglobal_constants-*.rlib)
    chrono=("$dep"/deps/libchrono-*.rlib)
    json=("$dep"/deps/libserde_json-*.rlib)
    serde=("$dep"/deps/libserde-*.rlib)
    [[ ${#base[@]} == 1 && ${#aws[@]} == 1 && ${#chrono[@]} == 1 && ${#serde[@]} == 1 && ${#json[@]} == 1 ]]
    for test in aux_and_samplers step_samplers aux_output common_run_settings indexed_node_metadata child_peers_report cli_results; do
        rustc +1.95.0 --test --edition=2024 -O -C panic=unwind \
            --extern "node_runtime=$dep/libnode_runtime.rlib" -L "dependency=$dep/deps" \
            --extern "node115_base=${base[0]}" --extern "global_constants=${aws[0]}" --extern "chrono=${chrono[0]}" --extern "serde=${serde[0]}" --extern "serde_json=${json[0]}" \
            "src/node-runtime/tests/$test.rs" -o "$d/$test$n"
        "$d/$test$n" --test-threads=1
    done
done
