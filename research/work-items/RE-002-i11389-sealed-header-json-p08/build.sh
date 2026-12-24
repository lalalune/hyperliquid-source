#!/bin/bash
# Builds the harness (RE-002-node115-deps-wave-alloy-serde plus feature sealed) with the given codegen-unit counts (default 3).
# usage (from the repository root): bash research/work-items/RE-002-i11389-sealed-header-json-p08/build.sh OUT [N ...]
# census.py reads OUT/allN/release/deps/*.o (written by -C save-temps).
set -euo pipefail
p=$(realpath research/work-items/RE-002-i11389-sealed-header-json-p08/harness); root=$(pwd); out=$(realpath -m "$1"); shift
zv=/home/ubuntu/hl/code_Mainnet/z_vendor  # vendor root of the #115 build (panic Location paths)
rustc +1.95.0 -V
for n in "${@:-3}"; do
    rm -rf "${out:?}/all$n"
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src --remap-path-prefix=$root/src/node115-db/vendor/serde_json-1.0.157=$zv/serde_json" CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n \
        CARGO_TARGET_DIR="$out/all$n" cargo +1.95.0 build --release --offline --locked \
        --features pack-slice,pack-read,json-str,json-slice,json-value,encode,wrapped,sealed --manifest-path "$p/Cargo.toml"
done
