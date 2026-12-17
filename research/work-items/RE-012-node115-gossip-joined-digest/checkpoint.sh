#!/bin/bash
d=${1:-work/runtime-gossip-115}
set -e
for n in 11 12; do
 dep="$d/build$n/release"
 args=()
 for lib in node115_abci net_utils bincode_fork node115_db; do
    path=("$dep"/deps/lib"$lib"-*.rlib)
    [[ ${#path[@]} == 1 ]]
    args+=(--extern "$lib=${path[0]}")
 done
 rustc +1.95.0 --edition=2024 -O --test src/hl-node/tests/gossip_checkpoint.rs --extern node_runtime="$dep/libnode_runtime.rlib" -L "dependency=$dep/deps" "${args[@]}" --out-dir "$d/join$n"
 "$d/join$n/gossip_checkpoint"
done
