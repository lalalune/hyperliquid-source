#!/bin/bash
# Two identical ThinLTO builds at 3 codegen units (counts 3..16 give the same 1077-byte bodies; 1 and 2 inline differently). Crates come from crates.io (or a warm cache) as pinned in Cargo.lock.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/twap-slice-collect}")
rustc +1.95.0 -Vv
for d in a b; do
    rm -rf "$out/$d"
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=3 \
        CARGO_TARGET_DIR=$out/$d cargo +1.95.0 build --release --locked --manifest-path "$p/Cargo.toml"
done
