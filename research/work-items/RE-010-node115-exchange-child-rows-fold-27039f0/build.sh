#!/bin/sh
# build.sh OUT: build the harness offline and keep the post-ThinLTO objects in OUT (nothing is linked or run)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"; out=$(cd "$1" && pwd)
cd "$here/harness"
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out" RUSTFLAGS="-Csave-temps -Clinker=true" \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu
