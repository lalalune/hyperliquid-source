#!/bin/bash
set -eu
root=$(mktemp -d work/vote-frames.XXXXXXXX)
echo "$root"
manifest=research/work-items/RE-008-node115-consensus-identity-batch-31/harness/Cargo.toml
for side in first second; do
    CARGO_HOME="$PWD/$root/$side/home" CARGO_TARGET_DIR="$PWD/$root/$side" \
        RUSTFLAGS="-Csave-temps -Clink-arg=-Wl,--emit-relocs" \
        cargo +1.95.0 build --release --locked --offline -j 5 \
        --target x86_64-unknown-linux-gnu --manifest-path "$manifest" >&2
done
