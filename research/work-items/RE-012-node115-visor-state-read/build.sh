#!/usr/bin/env bash
set -euo pipefail
out=${1:?relative path under work}
packet=research/work-items/RE-012-node115-visor-state-read
export CARGO_TARGET_DIR="$PWD/$out" CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin
export CARGO_HOME="$CARGO_TARGET_DIR/empty-home"
cargo +1.95.0 build --locked --offline --release --lib --manifest-path src/node-runtime/Cargo.toml
rustc +1.95.0 --edition=2024 -Copt-level=3 -Cpanic=unwind -Clto=thin \
    -L dependency="$out/release/deps" --extern node_runtime="$out/release/libnode_runtime.rlib" \
    --extern chrono="$(echo "$out"/release/deps/libchrono-*.rlib)" \
    "$packet/driver.rs" -o "$out/visor_read"
sha256sum "$out/visor_read"
