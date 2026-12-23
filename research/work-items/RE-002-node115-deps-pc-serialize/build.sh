#!/bin/bash
# Offline ThinLTO build of the Pc serializer probe (rustc 1.95.0, 16 codegen units, prefixed jemalloc).
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/deps-pc-serialize}")
rustc +1.95.0 -Vv
CARGO_TARGET_DIR=$out/test CARGO_INCREMENTAL=0 cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
for n in ${UNITS:-16}; do
    [ ! -e "$out/u$n" ] || { echo "$out/u$n exists" >&2; exit 1; }
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n CARGO_INCREMENTAL=0 \
        CARGO_TARGET_DIR=$out/u$n cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml"
done
