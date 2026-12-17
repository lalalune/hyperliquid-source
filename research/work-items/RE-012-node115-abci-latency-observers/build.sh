#!/usr/bin/env bash
set -euo pipefail
d=${1:?relative build directory under work}
p=research/work-items/RE-012-node115-abci-latency-observers
export CARGO_HOME="$PWD/$d/empty-home" CARGO_TARGET_DIR="$PWD/$d"
export CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin
cargo +1.95.0 build --offline --locked --release --lib --manifest-path src/node-runtime/Cargo.toml
dep="$d/release/deps"
rustc +1.95.0 --edition=2024 -Copt-level=3 -Cpanic=unwind -Clto=thin \
    --extern node_runtime="$d/release/libnode_runtime.rlib" -L dependency="$dep" \
    --extern node115_base="$(echo "$dep"/libnode115_base-*.rlib)" \
    --extern global_constants="$(echo "$dep"/libglobal_constants-*.rlib)" \
    --extern serde_json="$(echo "$dep"/libserde_json-*.rlib)" \
    "$p/driver.rs" -o "$d/abci_observers"
sha256sum "$d/abci_observers"
