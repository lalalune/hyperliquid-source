#!/bin/bash
# Compile the harness; it is never run. Usage: build.sh OUTPUT_DIRECTORY.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
cargo +1.95.0 rustc --bin ledger_delta --manifest-path "$packet/harness/Cargo.toml" --release --offline --locked \
    -j"${JOBS:-5}" --target x86_64-unknown-linux-gnu --target-dir "$out/target" -- -Csave-temps
mkdir -p "$out/objects"
find "$out/target" -name '*rcgu.o' -exec cp -t "$out/objects" {} +
