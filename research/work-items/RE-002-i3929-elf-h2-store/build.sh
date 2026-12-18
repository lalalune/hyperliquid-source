#!/usr/bin/env bash
set -eu
cd "work/$1"
h2=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/h2-0.3.26)
test "${#h2[@]}" = 1
test -f "$h2/Cargo.toml"
export RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD/hyper-fork=z_forks/hyper-fork --remap-path-prefix=hyper-fork=z_forks/hyper-fork --remap-path-prefix=$h2=/home/ubuntu/hl/code_Mainnet/z_vendor/h2"
cargo +1.95.0 build --offline --locked --release --target-dir "../$2" -j4
