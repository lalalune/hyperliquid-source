#!/bin/bash
# Build the probe with the release default of 16 codegen units. Run from anywhere.
# The layouts and the locked allocator dependency come from the earlier packet.
# DEPS_DIR may name an existing `target/release` of that locked dependency.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
layouts=$packet/../RE-012-node115-gossip-error-ownership
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
mkdir -p "$out/dependency"
cp "$layouts/error.rs" "$out/dependency/error.rs"
cp "$layouts/probe.toml" "$out/dependency/Cargo.toml"
cp "$layouts/probe.lock" "$out/dependency/Cargo.lock"
if [[ -z ${DEPS_DIR:-} ]]; then
    (cd "$out/dependency" && CARGO_TARGET_DIR="$out/target" \
        cargo +1.95.0 build --offline --locked --release -p tikv-jemallocator)
    DEPS_DIR=$out/target/release
fi
compiler=$(rustup which --toolchain 1.95.0 rustc)
common=(--edition=2021 -C opt-level=3 -C overflow-checks=yes -C embed-bitcode=yes)
jemalloc=("$DEPS_DIR"/deps/libtikv_jemallocator-*.rlib)
native=("$DEPS_DIR"/build/tikv-jemalloc-sys-*/out/lib)
[[ ${#jemalloc[@]} == 1 && ${#native[@]} == 1 ]]
# Relative source names keep checkout paths out of the objects.
cp "$packet/probe.rs" "$out/probe.rs"
cp "$layouts/error.rs" "$out/error.rs"
cd "$out"
for units in 16 1; do
    dir=units$units
    mkdir -p "$dir"
    "$compiler" "${common[@]}" --crate-type=rlib --out-dir "$dir" error.rs
    "$compiler" "${common[@]}" -C codegen-units=$units -C lto=thin --crate-type=cdylib \
        --emit=obj,link -C save-temps --out-dir "$dir" --extern "error=$dir/liberror.rlib" \
        -L "dependency=$DEPS_DIR/deps" -L "native=${native[0]}" \
        --extern "tikv_jemallocator=${jemalloc[0]}" probe.rs
done
