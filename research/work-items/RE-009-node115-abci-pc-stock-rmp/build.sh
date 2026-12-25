#!/bin/bash
# Offline ThinLTO build of the Pc probe with the type in its own crate and STOCK rmp-serde 1.3.0
# (rustc 1.95.0, 16 codegen units, prefixed jemalloc). No dependency source is modified.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/abci-pc-stock-rmp}")
if [ -e "$out" ]; then echo "$out exists" >&2; exit 1; fi
rustc +1.95.0 -Vv
echo "ff514bfd211e4cf9c7341fbface3735ceca4b7e46de9ff6df7ff92064d8eef83  $root/src/node-runtime/vendor/rmp-serde-1.3.0/src/encode.rs" | sha256sum -c
CARGO_TARGET_DIR=$out/test CARGO_INCREMENTAL=0 cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" 2>&1 | grep "test result"
RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out/u16 cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml"
