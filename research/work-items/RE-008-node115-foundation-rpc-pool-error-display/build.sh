#!/usr/bin/env bash
# From the repository root. Compiles twice, never runs the binaries.
set -eu
p=research/work-items/RE-008-node115-foundation-rpc-pool-error-display
for d in work/rpe-a work/rpe-b; do
    CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$PWD/$d" cargo +1.95.0 rustc --bin rpc-pool-error-display \
        --release --offline --locked --manifest-path "$p/Cargo.toml" -- -C link-arg=-Wl,--emit-relocs
done
