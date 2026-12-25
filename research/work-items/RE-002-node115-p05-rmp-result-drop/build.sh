#!/usr/bin/env bash
# Copies the harness out of the checkout and builds it once, keeping the objects ThinLTO writes.
set -euo pipefail
p=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?output directory}")
rm -rf "$out"; mkdir -p "$out"
rustc +1.95.0 -Vv
cp -r "$p/harness" "$out/h"
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build --release --locked --manifest-path "$out/h/Cargo.toml"
mkdir "$out/objects"
cp "$out"/target/release/deps/*.o "$out/objects/"
rm -rf "$out/target"
