#!/usr/bin/env bash
# From the repository root. Compiles twice, never runs the binaries.
set -eu
p=research/work-items/RE-008-i3911-consensus-error-display
for d in work/ced-a work/ced-b; do
    CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$PWD/$d" cargo +1.95.0 rustc --bin consensus-error-display \
        --release --offline --locked --manifest-path "$p/Cargo.toml" -- -C link-arg=-Wl,--emit-relocs
done
