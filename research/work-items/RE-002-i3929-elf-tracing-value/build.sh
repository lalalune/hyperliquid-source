#!/usr/bin/env bash
set -eu
cd "work/$1"
export RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD/hyper-fork=z_forks/hyper-fork --remap-path-prefix=hyper-fork=z_forks/hyper-fork"
cargo +1.95.0 build --offline --locked --release --target-dir "../$2" -j4
