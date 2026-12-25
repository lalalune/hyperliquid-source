#!/bin/bash
# ThinLTO builds at four and sixteen codegen units; the probe has no dependencies.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/stage-set-debug}")
rustc +1.95.0 -Vv
for n in 4 16; do
    rm -rf "$out/cgu$n"
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n \
        CARGO_TARGET_DIR=$out/cgu$n cargo +1.95.0 build --release --locked --manifest-path "$p/Cargo.toml"
done
