#!/bin/bash
# ThinLTO build at 16 codegen units. Crates come from crates.io (or a warm cache) as pinned in Cargo.lock.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/fx-entry-pair}")
rustc +1.95.0 -Vv
for n in 16; do
    rm -rf "$out/cgu$n"
    CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n \
        CARGO_TARGET_DIR=$out/cgu$n cargo +1.95.0 build --release --locked --manifest-path "$p/Cargo.toml"
done
