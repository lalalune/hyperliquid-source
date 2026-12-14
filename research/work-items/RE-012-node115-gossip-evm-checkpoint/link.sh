#!/bin/bash
# From the repository root after the two locked runtime builds.
set -euo pipefail
p=$(dirname "$0")
d=${1:-work/runtime-gossip-115}
allocator="$d/evm-pages-clean/target/release"
jemalloc=("$allocator"/deps/libtikv_jemallocator-*.rlib)
native=("$allocator"/build/tikv-jemalloc-sys-*/out/lib)
[[ ${#jemalloc[@]} == 1 && ${#native[@]} == 1 ]]
for n in 7 8; do
    dep="$d/build$n/release"
    mkdir -p "$d/checkpoint$n"
    rustc +1.95.0 --edition=2024 -O -C lto=thin -C save-temps --emit=obj,link \
        --extern node_runtime="$dep/libnode_runtime.rlib" -L "dependency=$dep/deps" \
        --extern "tikv_jemallocator=${jemalloc[0]}" -L "dependency=$allocator/deps" \
        -L "native=${native[0]}" "$p/replay.rs" --out-dir "$d/checkpoint$n"
    obj=("$d/checkpoint$n"/replay.node_runtime-*.o)
    [[ ${#obj[@]} == 1 ]]
    sha256sum "${obj[0]}"
    nm -S "${obj[0]}" | grep EvmCheckpointHome
    "$d/checkpoint$n/replay" > "$d/checkpoint$n/observed.txt"
    wc -l "$d/checkpoint$n/observed.txt"
done
