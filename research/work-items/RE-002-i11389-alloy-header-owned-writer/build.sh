#!/bin/bash
# Builds the unchanged RE-002-node115-deps-wave-alloy-serde harness with 3, 4 and 5 codegen units.
# usage (from the repository root): bash research/work-items/RE-002-i11389-alloy-header-owned-writer/build.sh OUT
# The objects compared by census.py are OUT/allN/release/deps/*.o (written by -C save-temps), N = 3, 4, 5.
set -euo pipefail
p=$(realpath research/work-items/RE-002-node115-deps-wave-alloy-serde); root=$(pwd); out=$(realpath -m "$1")
rustc +1.95.0 -V
for n in 3 4 5; do
    rm -rf "${out:?}/all$n"
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n \
        CARGO_TARGET_DIR="$out/all$n" cargo +1.95.0 build --release --offline --locked \
        --features pack-slice,pack-read,json-str,json-slice,json-value,encode,wrapped --manifest-path "$p/Cargo.toml"
done
