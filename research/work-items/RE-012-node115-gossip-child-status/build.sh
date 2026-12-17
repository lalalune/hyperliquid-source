#!/usr/bin/env bash
# Run from the repository root with a distinct relative output path for each build.
set -euo pipefail
out=${1:?relative path under work}
packet=research/work-items/RE-012-node115-gossip-child-status
allocator=research/work-items/RE-012-node115-gossip-error-ownership
export CARGO_TARGET_DIR="$PWD/$out"
export CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
if [[ -z ${DEPS_DIR:-} ]]; then
    mkdir -p "$out/alloc"
    cp "$allocator/probe.toml" "$out/alloc/Cargo.toml"
    cp "$allocator/probe.lock" "$out/alloc/Cargo.lock"
    cp "$allocator/error.rs" "$out/alloc/"
    cargo +1.95.0 build --locked --offline --release -p tikv-jemallocator \
        --manifest-path "$out/alloc/Cargo.toml"
    DEPS_DIR="$out/release"
fi
export CARGO_HOME="$CARGO_TARGET_DIR/empty-home"
cargo +1.95.0 build --locked --offline --release --lib --manifest-path src/node-runtime/Cargo.toml --features serde_json/raw_value,serde_json/unbounded_depth
dep="$out/release/deps"
native=("$DEPS_DIR"/build/tikv-jemalloc-sys-*/out/lib)
jemalloc=("$DEPS_DIR"/deps/libtikv_jemallocator-*.rlib)
[[ ${#native[@]} == 1 && ${#jemalloc[@]} == 1 ]]
for units in 3 4; do
    mkdir -p "$out/child-$units"
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Cpanic=unwind -Clto=thin -Csave-temps -Ccodegen-units=$units \
        --crate-type=cdylib --out-dir "$out/child-$units" -L dependency="$dep" \
        --extern node_runtime="$out/release/libnode_runtime.rlib" \
        --extern serde_json="$(echo "$dep"/libserde_json-*.rlib)" --extern serde="$(echo "$dep"/libserde-*.rlib)" \
        --extern rmp_serde="$(echo "$dep"/librmp_serde-*.rlib)" \
        -L "dependency=$DEPS_DIR/deps" -L "native=${native[0]}" \
        --extern "tikv_jemallocator=${jemalloc[0]}" "$packet/probe.rs"
    sha256sum "$out/child-$units"/probe.probe.*.rcgu.o
done
rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Cpanic=unwind -Clto=thin \
    -L dependency="$dep" --extern node_runtime="$out/release/libnode_runtime.rlib" \
    --extern chrono="$(echo "$dep"/libchrono-*.rlib)" \
    "$packet/driver.rs" -o "$out/child_status"
sha256sum "$out/child_status"
