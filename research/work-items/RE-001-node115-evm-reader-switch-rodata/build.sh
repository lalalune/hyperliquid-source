#!/bin/bash
set -euo pipefail
out=${1:?fresh directory in work/}
export CARGO_INCREMENTAL=0
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-Csave-temps -Clinker=true -Csymbol-mangling-version=v0"
d=research/work-items/RE-011-alt-evm-decoders/harness
mkdir -p "$out"
for feature in wire-only bytes-seq; do
    cargo +1.95.0 build -j5 --offline --locked --release --target x86_64-unknown-linux-gnu \
        --manifest-path "$d/Cargo.toml" --target-dir "$out/evm" --features "$feature"
done
