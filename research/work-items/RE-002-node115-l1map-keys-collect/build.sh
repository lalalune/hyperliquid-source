#!/bin/bash
# Two identical ThinLTO builds at 3 codegen units (4 gives the same bodies; 2, 5, 8 and 16 inline differently).
# Crates come from crates.io (or a warm cache) as pinned in Cargo.lock.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/l1map-keys-collect}")
rustc +1.95.0 -Vv
for d in a b; do
    rm -rf "$out/$d"
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=3 CARGO_TARGET_DIR=$out/$d cargo +1.95.0 rustc -p app --release --locked \
        --manifest-path "$p/Cargo.toml" -- -C save-temps --remap-path-prefix=$root=/src
done
