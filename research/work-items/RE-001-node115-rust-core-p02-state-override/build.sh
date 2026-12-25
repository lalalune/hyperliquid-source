#!/usr/bin/env bash
# Build the evm_rpc_api harness (eth_call and eth_estimateGas only, in the binary crate; alloy-serde 2.1.1) into TARGET_DIR.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: build.sh TARGET_DIR}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$here/crate"
sysroot=$(rustc +1.95.0 --print sysroot)
cargo +1.95.0 fetch --locked
CARGO_INCREMENTAL=0 RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps --remap-path-prefix=$here/crate=/home/ubuntu/hl/code_Mainnet --remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860" \
    cargo +1.95.0 build --release --offline --locked --target-dir "$out"
