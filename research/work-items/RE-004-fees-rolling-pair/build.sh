#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
for build in pair-a pair-b pair-neg; do
    export RUSTFLAGS="-Csave-temps"
    if [[ $build != pair-neg ]]; then
        RUSTFLAGS+=" -Cllvm-args=-unswitch-threshold=200"
    fi
    cargo +1.95.0 build --release --offline --locked -j4 --manifest-path "$p/Cargo.toml" --target-dir "work/$build"
done
unset RUSTFLAGS
cargo +1.95.0 test --offline --locked -j4 --manifest-path "$p/Cargo.toml" --target-dir work/pair-tests --lib -- --test-threads=1
