#!/bin/bash
# Builds the unchanged RE-002-node115-deps-wave-alloy-serde harness once more, with 4 codegen units.
# usage (from the repository root): bash research/work-items/RE-002-i11389-alloy-header-owned-writer/build.sh OUT
# The objects compared by census.py are OUT/all4/release/deps/*.o (written by -C save-temps).
set -euo pipefail
p=$(realpath research/work-items/RE-002-node115-deps-wave-alloy-serde); root=$(pwd); out=$(realpath -m "$1")
rustc +1.95.0 -V
rm -rf "${out:?}/all4"
RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 \
    CARGO_TARGET_DIR="$out/all4" cargo +1.95.0 build --release --offline --locked \
    --features pack-slice,pack-read,json-str,json-slice,json-value,encode,wrapped --manifest-path "$p/Cargo.toml"
