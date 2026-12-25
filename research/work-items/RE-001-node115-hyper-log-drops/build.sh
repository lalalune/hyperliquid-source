#!/bin/bash
set -eu
h=research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_log4rs_chrono_hyper16
export CARGO_TARGET_DIR="$PWD/$1" RUSTFLAGS="-C save-temps"
for flag in -Ccodegen-units=32 -Cllvm-args=-inline-threshold=150;do
    cargo +1.95.0 rustc --manifest-path "$h/Cargo.toml" --offline --locked --release -j4 -- "$flag"
done
