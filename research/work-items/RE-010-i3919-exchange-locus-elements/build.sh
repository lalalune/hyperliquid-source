#!/usr/bin/env bash
set -eu
mkdir "$1"
export CARGO_TARGET_DIR="$(realpath "$1")"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true -Cllvm-args=-threads=2"
cd research/work-items/RE-008-fam-a-order-decoders/state
cargo +1.95.0 build --target x86_64-unknown-linux-gnu --release --locked --offline -j2 --features exchange,fam_a_decode/sizes
