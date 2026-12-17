#!/usr/bin/env bash
# Build the clean-room home-node gate model and copy its binary to OUT/hl.
# Usage: bash build.sh OUT   (needs rustc 1.95.0)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
rustc +1.95.0 --version
(cd "$here/model" && RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build --release --offline --locked -q)
cp "$out/target/release/hl" "$out/hl"
