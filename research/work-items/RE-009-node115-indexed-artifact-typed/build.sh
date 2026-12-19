#!/usr/bin/env bash
# Build the harness with rustc 1.95.0 (ThinLTO, node_artifacts in 6 codegen units). Usage: build.sh OUT_DIR.
# Prints the deps directory that match.py reads. Nothing is linked (linker=true); the objects compared are
# the post-ThinLTO *.rcgu.o.rcgu.o files kept by -C save-temps.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
deps="$out/x86_64-unknown-linux-gnu/release/deps"
rm -f "$deps"/node_artifacts*
touch "$here/harness/l/src/lib.rs" "$here/harness/b/src/main.rs"
RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true ${EXTRA_RUSTFLAGS:-}" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$here/harness/Cargo.toml" >&2
echo "$deps"
