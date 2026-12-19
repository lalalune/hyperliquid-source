#!/bin/bash
# Offline builds of the RE-002-node115-deps-wave-requests probe at 16 codegen units,
# changing only the Cargo release-profile LTO setting.
set -euo pipefail
root=$(git rev-parse --show-toplevel); p=$root/research/work-items/RE-002-node115-deps-wave-requests
out=${OUT:-$root/work/i11391-lto}
rustc +1.95.0 -V
for mode in ${MODES:-off false thin fat}; do
    rm -rf "$out/$mode"
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
        CARGO_PROFILE_RELEASE_LTO=$mode CARGO_TARGET_DIR=$out/$mode \
        cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml" 2>&1 | tail -2
    echo "built $mode"
done
