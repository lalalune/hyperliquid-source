#!/usr/bin/env bash
# Build this packet's copy of the indexmap contains_key harness into DIR;
# the compared objects are in DIR/release/deps. Pass v0 as a second argument for the label build.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
flags="-C save-temps"
if [ "${2:-}" = v0 ]; then flags="$flags -C symbol-mangling-version=v0"; fi
RUSTFLAGS="$flags" cargo +1.95.0 build --release --offline --locked --manifest-path "$here/harness/Cargo.toml" --target-dir "$1"
