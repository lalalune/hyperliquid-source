#!/bin/bash
# Run from repo root. The locked allocator build is shared with the cache experiment.
set -euo pipefail
p=$(dirname "$0")
out=${1:-work/runtime-gossip-115/evm-pages}
mkdir -p "$out"
if [[ -z ${DEPS_DIR:-} ]]; then
    allocator="$p/../RE-012-node115-gossip-error-ownership"
    cp "$allocator/error.rs" "$out"
    cp "$allocator/probe.toml" "$out/Cargo.toml"
    cp "$allocator/probe.lock" "$out/Cargo.lock"
    CARGO_TARGET_DIR="$PWD/$out/target" cargo +1.95.0 build -j2 --offline --locked --release \
        --manifest-path "$out/Cargo.toml" -p tikv-jemallocator
    DEPS_DIR="$out/target/release"
fi
jemalloc=("$DEPS_DIR"/deps/libtikv_jemallocator-*.rlib)
native=("$DEPS_DIR"/build/tikv-jemalloc-sys-*/out/lib)
[[ ${#jemalloc[@]} == 1 && ${#native[@]} == 1 ]]
common=(--edition=2021 -C overflow-checks=yes -C opt-level=3 -C embed-bitcode=yes -A dead_code)
for dir in "$out"/{first,second}; do
    mkdir -p "$dir"
    rustc +1.95.0 "${common[@]}" -C relocation-model=pie -C codegen-units=1 \
        --crate-type=rlib "$p/batch.rs" --out-dir "$dir"
    rustc +1.95.0 "${common[@]}" --crate-type=bin --extern batch="$dir/libbatch.rlib" \
        -L dependency="$dir" --extern "tikv_jemallocator=${jemalloc[0]}" \
        -L "dependency=$DEPS_DIR/deps" -L "native=${native[0]}" \
        -C lto=thin -C save-temps --emit=obj,link "$p/link.rs" --out-dir "$dir"
    sha256sum "$dir"/link.batch.batch.*o
    nm -S "$dir"/link.batch.batch.*o | grep -E '5batch[467]|reserve21do_reserve_and_handle'
    "$dir/link"
done
