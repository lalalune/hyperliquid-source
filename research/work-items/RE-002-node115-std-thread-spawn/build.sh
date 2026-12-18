#!/bin/bash
# Offline ThinLTO builds at four codegen-unit counts.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/std-thread-spawn}")
rustc +1.95.0 -Vv
for n in 16 1 2 3; do
    rm -rf "$out/cgu$n"
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n \
        CARGO_TARGET_DIR=$out/cgu$n cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml"
done
