#!/usr/bin/env bash
set -eu
export RUSTFLAGS="-Csymbol-mangling-version=v0"
cargo +1.95.0 rustc --bin row_reads --manifest-path "$(dirname "$0")/Cargo.toml" \
    --release --offline --locked -j5 --target x86_64-unknown-linux-gnu --target-dir "$1" -- -Csave-temps -Ccodegen-units=16
