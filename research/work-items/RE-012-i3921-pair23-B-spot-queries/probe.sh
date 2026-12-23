#!/bin/sh
# Run from the repository root with a fresh, private build directory.
set -eu
p=$(dirname "$0")
build=$(mktemp -d "${TMPDIR:-/tmp}/spot-reader.XXXXXXXX")
trap 'rm -rf "$build"' EXIT
export CARGO_TARGET_DIR="$build/target" CARGO_BUILD_JOBS=1
cargo +1.95.0 build --manifest-path src/info-api/Cargo.toml --locked --offline --lib
deps="$CARGO_TARGET_DIR/debug/deps"
rustc +1.95.0 --edition=2021 "$p/${1:-probe}.rs" -L "dependency=$deps" \
    --extern "info_api=$CARGO_TARGET_DIR/debug/libinfo_api.rlib" \
    --extern "global_constants=$(find "$deps" -name 'libglobal_constants-*.rlib')" \
    -o "$build/probe"
"$build/probe"
