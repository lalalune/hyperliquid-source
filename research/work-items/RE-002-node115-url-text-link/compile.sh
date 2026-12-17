#!/bin/sh
set -eu
packet=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
: "${CARGO_TARGET_DIR:?use a fresh absolute target directory}"
cache=${CARGO_HOME:-$HOME/.cargo}/registry/src/index.crates.io-1949cf8c6b5b557f
src=/home/ubuntu/hl/code_Mainnet/z_vendor
export RUSTFLAGS="-Csave-temps --remap-path-prefix=$cache/url-2.5.4=$src/url --remap-path-prefix=$cache/percent-encoding-2.3.1=$src/percent-encoding --remap-path-prefix=$cache/form_urlencoded-1.2.1=$src/form_urlencoded"
cargo +1.95.0 build --offline --locked --manifest-path "$packet/probe/Cargo.toml" --release --target x86_64-unknown-linux-gnu
