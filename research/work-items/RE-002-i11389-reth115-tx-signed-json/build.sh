#!/bin/bash
# Builds the reth115 probe harness at 3 codegen units, once with the notx feature (the recipe) and once without it
# (control: the Alloy Tx types also get the generic pack/json roots of the parent harness).
# usage (from the repository root): bash research/work-items/RE-002-i11389-reth115-tx-signed-json/build.sh OUT
# Objects compared by census.py: OUT/all3/release/deps/*.o (recipe) and OUT/ctl3/release/deps/*.o (control).
set -euo pipefail
p=$(realpath research/work-items/RE-002-i11389-reth115-tx-signed-json); root=$(pwd); out=$(realpath -m "$1")
rustc +1.95.0 -V
base=pack-slice,pack-read,json-str,json-slice,json-value,encode,wrapped,reth115
for v in all3:$base,notx ctl3:$base; do
    name=${v%%:*}; feats=${v#*:}
    rm -rf "${out:?}/$name"
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=3 CARGO_INCREMENTAL=0 \
        CARGO_TARGET_DIR="$out/$name" cargo +1.95.0 build --release --offline --locked \
        --features "$feats" --manifest-path "$p/Cargo.toml"
done
