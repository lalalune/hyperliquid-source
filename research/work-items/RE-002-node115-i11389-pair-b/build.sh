#!/usr/bin/env bash
set -eu
p=research/work-items/RE-002-node115-i11389-pair-b
w="$PWD/work/i11389-pair-b"
mkdir -p "$w"
export TMPDIR="$w" CARGO_INCREMENTAL=0
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
for run in first second; do
    echo "$run"
    cargo +1.95.0 rustc --manifest-path "$p/Cargo.toml" --target-dir "$w/$run" \
        --release --locked --offline --target x86_64-unknown-linux-gnu -j1 -- \
        -Csave-temps -Cllvm-args=-inlinecold-threshold=110 -Cllvm-args=-inline-cold-callsite-threshold=110
done
