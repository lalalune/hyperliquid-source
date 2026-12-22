#!/bin/bash
# Offline ThinLTO build of the harness (default 16 codegen units); crates come from vendored sources in this repository by path.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); out=$(realpath -m "${1:-$p/../../../work/priv-qty-any-num}")
rustc +1.95.0 -Vv
rm -rf "$out/u16"
CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
    CARGO_TARGET_DIR="$out/u16" cargo +1.95.0 build --release --offline --locked --manifest-path "$p/harness/Cargo.toml"
