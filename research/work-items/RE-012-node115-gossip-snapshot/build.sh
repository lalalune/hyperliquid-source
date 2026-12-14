#!/bin/bash
# Run from the repository root. Reuse the locked #115 allocator probe.
set -euo pipefail
p=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:-work/runtime-gossip-115/snapshot-objects}")
mkdir -p "$out"
if [[ -z ${DEPS_DIR:-} ]]; then
    allocator="$p/../RE-012-node115-gossip-error-ownership"
    cp "$allocator/error.rs" "$out"
    cp "$allocator/probe.toml" "$out/Cargo.toml"
    cp "$allocator/probe.lock" "$out/Cargo.lock"
    CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build -j2 --offline --locked --release \
        --manifest-path "$out/Cargo.toml" -p tikv-jemallocator
    DEPS_DIR="$out/target/release"
fi
jemalloc=("$DEPS_DIR"/deps/libtikv_jemallocator-*.rlib)
native=("$DEPS_DIR"/build/tikv-jemalloc-sys-*/out/lib)
[[ ${#jemalloc[@]} == 1 && ${#native[@]} == 1 ]]
common=(--edition=2021 -C overflow-checks=yes -C opt-level=3 -C embed-bitcode=yes)
for dir in "$out"/{first,second}; do
    mkdir -p "$dir"
    rustc +1.95.0 "${common[@]}" --crate-type=rlib "$p/state.rs" --out-dir "$dir"
    rustc +1.95.0 "${common[@]}" --crate-type=cdylib --extern state="$dir/libstate.rlib" \
        --extern "tikv_jemallocator=${jemalloc[0]}" -L "dependency=$DEPS_DIR/deps" \
        -L "native=${native[0]}" -C lto=thin -C save-temps --emit=obj,link \
        "$p/link.rs" --out-dir "$dir"
    sha256sum "$dir"/link.state.state.*o
    nm -S "$dir"/link.state.state.*o | grep compute
done
rustc +1.95.0 --edition=2021 --test "$p/cache_tests.rs" --extern state="$out/first/libstate.rlib" \
    -o "$out/cache-tests"
"$out/cache-tests"
