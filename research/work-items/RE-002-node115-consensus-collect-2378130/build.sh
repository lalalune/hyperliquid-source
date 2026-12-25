#!/bin/bash
# Two identical ThinLTO builds at 2 codegen units (3 or more units place one lea after the capacity check; see offline.log). Crates come from crates.io (or a warm cache) as pinned in Cargo.lock.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/consensus-collect-2378130}")
rustc +1.95.0 -Vv
for d in a b; do
    rm -rf "$out/$d"
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=2 \
        CARGO_TARGET_DIR=$out/$d cargo +1.95.0 build --release --locked --manifest-path "$p/Cargo.toml"
done
