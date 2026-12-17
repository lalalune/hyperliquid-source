#!/bin/bash
# build.sh HARNESS TARGET_DIR [cargo arguments]: offline Rust 1.95.0 build that keeps the post-ThinLTO objects.
# The objects to compare are TARGET_DIR/x86_64-unknown-linux-gnu/release/deps/*.rcgu.o.rcgu.o. Nothing is linked.
set -eu
here=$(cd "$(dirname "$0")" && pwd); harness=$1; mkdir -p "$2"; CARGO_TARGET_DIR=$(cd "$2" && pwd); export CARGO_TARGET_DIR; shift 2
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true"
cd "$here/harness/$harness"
exec cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu -j2 "$@"
