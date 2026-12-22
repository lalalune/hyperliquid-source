#!/bin/bash
# Offline ThinLTO build of the foundation L1Map serde visitor harness, as that packet's README gives it.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../..")
out=$(realpath -m "${1:-$root/work/vendored-p05-l1map-callees}")
h=$root/research/work-items/RE-001-node115-foundation-l1-map-serde-visitors/harness
[ ! -e "$out" ] || { echo "$out exists" >&2; exit 1; }
rustc +1.95.0 -Vv
RUSTFLAGS='-C link-arg=-Wl,--unresolved-symbols=ignore-all -C save-temps -C symbol-mangling-version=v0' \
    CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out cargo +1.95.0 build --release --offline --locked \
    --target x86_64-unknown-linux-gnu --manifest-path "$h/Cargo.toml"
