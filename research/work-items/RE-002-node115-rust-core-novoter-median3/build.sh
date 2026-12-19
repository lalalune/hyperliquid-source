#!/bin/bash
# Compile the RE-008-alt-vote-trackers harness unchanged (rustc 1.95.0, its own lock file) and copy its objects; nothing is run.
# Usage: build.sh OUTPUT_DIRECTORY
set -euo pipefail
packet=$(realpath "$(dirname "$0")"); out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
rm -rf "$out/objects" "$out/target"; mkdir -p "$out/objects"; cd "$packet/../RE-008-alt-vote-trackers/harness"
CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_TARGET_DIR="$out/target" \
    cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu
cp "$out"/target/x86_64-unknown-linux-gnu/release/deps/alt_state_decode_bin-*.rcgu.o "$out/objects/"
rm -rf "$out/target"
