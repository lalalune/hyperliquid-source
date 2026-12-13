#!/bin/bash
# Run from the repository root. The optional directory contains Cargo's release build.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:-work/runtime-gossip-115/ownership}")
mkdir -p "$out"
cp "$packet"/{error,startup}.rs "$out"
cp "$packet"/probe.toml "$out"/Cargo.toml
cp "$packet"/probe.lock "$out"/Cargo.lock
cd "$out"
if [[ -z ${DEPS_DIR:-} ]]; then
    CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build -j4 --offline --locked --release -p tikv-jemallocator
    DEPS_DIR="$out/target/release"
fi
compiler=$(rustup which --toolchain 1.95.0 rustc)
common=(--edition=2021 -C overflow-checks=yes -C opt-level=3 -C embed-bitcode=yes)
jemalloc=("$DEPS_DIR"/deps/libtikv_jemallocator-*.rlib)
native=("$DEPS_DIR"/build/tikv-jemalloc-sys-*/out/lib)
[[ ${#jemalloc[@]} == 1 && ${#native[@]} == 1 ]]
for dir in first second; do
    mkdir -p "$dir"
    "$compiler" "${common[@]}" --crate-type=rlib error.rs --out-dir "$dir"
    "$compiler" "${common[@]}" --extern "error=$dir/liberror.rlib" -C lto=thin \
        --crate-type=cdylib --emit=obj,link -C save-temps --out-dir "$dir" \
        -L "dependency=$DEPS_DIR/deps" -L "native=${native[0]}" \
        --extern "tikv_jemallocator=${jemalloc[0]}" startup.rs
    sha256sum "$dir"/startup.startup.*.o
done
