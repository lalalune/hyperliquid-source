#!/bin/bash
# Two identical ThinLTO builds at 4 codegen units (8 gives the same body; at 2 and 3 no out-of-line from_iter, at 5 a 1,410-byte one).
# Crates come from crates.io (or a warm cache) as pinned in Cargo.lock.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/l1map-row208-collect}")
rustc +1.95.0 -Vv
for d in a b; do
    rm -rf "$out/$d"
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 CARGO_TARGET_DIR=$out/$d cargo +1.95.0 rustc -p app --release --locked \
        --manifest-path "$p/Cargo.toml" -- -C save-temps --remap-path-prefix=$root=/src
done
