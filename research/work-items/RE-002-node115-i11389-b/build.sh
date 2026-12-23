#!/bin/bash
set -eu
export CARGO_HOME=${CARGO_HOME:-/usr/local/cargo}
packet=$(dirname "$0")
export CARGO_TARGET_DIR="$PWD/work/i11389-b"
root=$(echo "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/idna-1.0.3)
cargo +1.95.0 rustc --manifest-path "$packet/Cargo.toml" --offline --locked -j2 --release -p idna --lib -- --remap-path-prefix="$root=/home/ubuntu/hl/code_Mainnet/z_vendor/idna" --emit=obj
