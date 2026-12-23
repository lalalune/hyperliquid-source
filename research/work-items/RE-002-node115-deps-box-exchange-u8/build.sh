#!/bin/bash
# Offline ThinLTO build of the Box<Exchange> U8 deserializer probe (rustc 1.95.0, default 16 codegen units, prefixed jemalloc).
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/deps-box-exchange-u8}")
rustc +1.95.0 -Vv
CARGO_TARGET_DIR=$out/test CARGO_INCREMENTAL=0 cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
# Codegen units are left at Cargo's default (16, not passed to rustc). An explicit -C codegen-units=16 turns off
# rustc's merging of small units and gives a different partition here (see README).
[ ! -e "$out/u16" ] || { echo "$out/u16 exists" >&2; exit 1; }
RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 \
    CARGO_TARGET_DIR=$out/u16 cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml"
