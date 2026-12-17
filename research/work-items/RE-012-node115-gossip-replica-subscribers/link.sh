#!/bin/bash
set -euo pipefail
d=${1:-work/runtime-gossip-115}
for n in 122 123; do
    dep="$d/build$n/release"
    flags=(--extern "node_runtime=$dep/libnode_runtime.rlib" -L "dependency=$dep/deps")
    for lib in chrono serde serde_json rmp_serde node115_nested_certificate_decision; do
        rlib=("$dep/deps/lib$lib"-*.rlib)
        [[ ${#rlib[@]} == 1 ]]
        flags+=(--extern "$lib=${rlib[0]}")
    done
    for test in gossip_replay gossip_relay; do
        rustc +1.95.0 --test --edition=2024 -O -C panic=unwind "${flags[@]}" \
            "src/node-runtime/tests/$test.rs" -o "$d/$test$n"
        "$d/$test$n" --test-threads=1
    done
done
