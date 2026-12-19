#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
rm -rf "${out:?}/release" "$out/objects"
cd "$here/probe"
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out" RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked
mkdir "$out/objects"
for o in "$out"/release/deps/user_state_default-*.rcgu.o; do
    if [[ $(head -c 4 "$o" | tail -c 3) == ELF ]]; then cp "$o" "$out/objects/"; fi
done
