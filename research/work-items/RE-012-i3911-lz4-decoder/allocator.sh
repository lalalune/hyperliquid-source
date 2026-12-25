#!/usr/bin/env bash
# Run after build.sh. Preserve the three unprofiled links as controls.
set -euo pipefail
root=${1:?pass the completed build.sh output directory}
for side in first second; do
    d="$root/$side"
    sed -i 's/^tikv-jemallocator = "=0.6.0"$/tikv-jemallocator = { version = "=0.6.0", features = ["stats", "profiling"] }/' "$d/Cargo.toml"
    export CARGO_TARGET_DIR="$PWD/$d/out" RUSTFLAGS=-Csave-temps
    for bits in 57 48; do
        export JEMALLOC_SYS_WITH_LG_VADDR="$bits"
        mkdir "$d/vaddr$bits"
        cargo +1.95.0 rustc -j4 --release --locked --offline --manifest-path "$d/Cargo.toml" -- \
            -Ccodegen-units=3 -Clink-arg=-Wl,--emit-relocs
        cp "$CARGO_TARGET_DIR/release/lz4-error-and-limited-display-115" "$d/vaddr$bits/decoder"
    done
done
