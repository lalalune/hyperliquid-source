#!/bin/sh
# build.sh OUT: compile the offline Rust 1.95.0 harness and keep post-ThinLTO objects in OUT.
# Nothing built is linked or executed; captured node binaries are never executed.
set -eu
if [ "$#" -lt 1 ]; then
  echo "usage: $0 OUT_DIR" >&2
  exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
cargo_home=${CARGO_HOME:-"$out/cargo-home"}
mkdir -p "$cargo_home"

CARGO_HOME="$cargo_home" \
CARGO_TARGET_DIR="$out/target" \
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" \
CARGO_INCREMENTAL=0 \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=true \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C save-temps --remap-path-prefix=$here/harness=/src --remap-path-prefix=$repo=/repo" \
  cargo +1.95.0 build --release --offline --locked \
    --target x86_64-unknown-linux-gnu \
    --manifest-path "$here/harness/Cargo.toml"
