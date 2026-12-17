#!/usr/bin/env bash
# Run from the repository root with a distinct relative output path for each build.
set -euo pipefail
out=${1:?relative path under work}
packet=research/work-items/RE-012-node115-replica-serialization
allocator=research/work-items/RE-012-node115-gossip-error-ownership
export CARGO_TARGET_DIR="$PWD/$out"
export CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin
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
cargo +1.95.0 build --locked --offline --release --lib --manifest-path src/node-runtime/Cargo.toml
dep="$out/release/deps"
mkdir -p "$out/stream-cgus"
native=("$DEPS_DIR"/build/tikv-jemalloc-sys-*/out/lib)
jemalloc=("$DEPS_DIR"/deps/libtikv_jemallocator-*.rlib)
[[ ${#native[@]} == 1 && ${#jemalloc[@]} == 1 ]]
rustc +1.95.0 --edition=2024 -Copt-level=3 -Cpanic=unwind -Clto=thin -Csave-temps \
    --crate-type=cdylib --out-dir "$out/stream-cgus" -L dependency="$dep" \
    --extern node_runtime="$out/release/libnode_runtime.rlib" \
    -L "dependency=$DEPS_DIR/deps" -L "native=${native[0]}" \
    --extern "tikv_jemallocator=${jemalloc[0]}" "$packet/probe.rs"
sha256sum "$out/stream-cgus"/probe.probe.*.rcgu.o
rustc +1.95.0 --edition=2024 -Copt-level=3 -Cpanic=unwind -Clto=thin \
    --extern node_runtime="$out/release/libnode_runtime.rlib" -L dependency="$dep" \
    --extern net_utils="$(echo "$dep"/libnet_utils-*.rlib)" \
    --extern serde="$(echo "$dep"/libserde-*.rlib)" \
    "$packet/frames.rs" -o "$out/frames"
"$out/frames" > "$out/frames.bin"
sha256sum "$out"/{frames,frames.bin}
mkdir -p "$out/error-cgus"
rustc +1.95.0 --edition=2024 -Copt-level=3 -Cpanic=unwind -Clto=thin -Csave-temps \
    --crate-type=cdylib --out-dir "$out/error-cgus" -L dependency="$dep" \
    --extern rmp_serde="$(echo "$dep"/librmp_serde-*.rlib)" \
    --extern serde="$(echo "$dep"/libserde-*.rlib)" \
    -L "dependency=$DEPS_DIR/deps" -L "native=${native[0]}" \
    --extern "tikv_jemallocator=${jemalloc[0]}" "$packet/format.rs"
sha256sum "$out/error-cgus"/format.format.*.rcgu.o
