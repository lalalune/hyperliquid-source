#!/bin/bash
# Offline ThinLTO builds at four codegen-unit counts; crates come from the vendored sources in this repository by path.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/rayon-bridge-jobs}")
rustc +1.95.0 -Vv
for n in 16 4 1 64; do
    rm -rf "$out/u$n"
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n \
        CARGO_TARGET_DIR=$out/u$n cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml"
done
