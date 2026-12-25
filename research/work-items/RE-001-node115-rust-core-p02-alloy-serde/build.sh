#!/usr/bin/env bash
# Build the evm_rpc_api harness (RE-011 evm-rpc server macro sources, alloy-serde pinned to 2.1.1) into TARGET_DIR.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: build.sh TARGET_DIR}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$here/crate"
cargo +1.95.0 fetch --locked
CARGO_INCREMENTAL=0 RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps --remap-path-prefix=$here/crate=/home/ubuntu/hl/code_Mainnet" \
    cargo +1.95.0 build --release --offline --locked --target-dir "$out"
