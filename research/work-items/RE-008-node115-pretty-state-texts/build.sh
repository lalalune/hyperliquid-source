#!/usr/bin/env bash
# build.sh DIR: build both binaries with four codegen units. The post-LTO objects stay in DIR/t/release/deps.
set -eu
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; dir=$(cd "$1" && pwd)
RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=5 \
  cargo +1.95.0 build --release --offline --locked --manifest-path "$here/harness/Cargo.toml" --target-dir "$dir/t"
rm -f "$dir"/t/release/deps/*.bc
