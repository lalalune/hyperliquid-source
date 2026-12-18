#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-012-node115-startup-end-height-rebuild/probe
out=${1:?pass a fresh output path under work/}
mkdir "$out"
CARGO_TARGET_DIR="$PWD/$out/target" RUSTFLAGS="-C save-temps" \
    cargo +1.95.0 rustc --release --locked --offline -j3 --manifest-path "$p/Cargo.toml" \
    -p hl --bin hl -- -C linker=true -C llvm-args=-phi-node-folding-threshold=0 -C llvm-args=-threads=1
