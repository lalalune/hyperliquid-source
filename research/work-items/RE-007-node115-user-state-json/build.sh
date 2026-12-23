#!/bin/bash
# Compile the harness; it is never run. Usage: build.sh OUTPUT_DIRECTORY.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_INCREMENTAL=0
cargo +1.95.0 build -j"${JOBS:-5}" --profile units12 --offline --locked -p alt_trading_json_decode_bin \
    --manifest-path "$packet/harness/Cargo.toml" --target-dir "$out/target"
mkdir -p "$out/objects"
find "$out/target/units12/deps" -name '*.rcgu.o.rcgu.o' -exec cp -t "$out/objects" {} +
