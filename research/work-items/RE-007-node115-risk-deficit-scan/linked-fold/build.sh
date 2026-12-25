#!/bin/bash
set -eu
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for dir in "$@"; do
    cargo +1.95.0 build --offline --locked --release --bin recon \
        --manifest-path src/node115-risk-deficit-scan/Cargo.toml --target-dir "$dir"
done
