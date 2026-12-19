#!/usr/bin/env bash
# Usage: build.sh OUT_DIR. Builds crate/ (MIT probe; anyhow 1.0.86 from src/node115-base/vendor) with
# rustc 1.95.0, ThinLTO, checked overflow and --emit-relocs, offline and locked, and copies the linked
# probe to OUT_DIR/probe. Nothing is run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
rustc +1.95.0 --version
(cd "$here/crate" && CARGO_TARGET_DIR="$out/target" RUSTFLAGS="-Clink-arg=-Wl,--emit-relocs" \
  cargo +1.95.0 build --release --locked --offline -q)
cp "$out/target/release/anyhow-display-ref" "$out/probe"
sha256sum "$out/probe"
