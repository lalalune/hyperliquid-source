#!/usr/bin/env bash
set -euo pipefail
y=research/work-items/RE-009-node115-rocksdb-checkpoint-properties
t=${1:-$(mktemp -d "$PWD/work/db-props.XXXXXXXX")}
export CARGO_TARGET_DIR="$t" RUSTFLAGS="-C save-temps"
# One sixteen-unit build now reproduces creation and the remaining paths
# (README, check-mode rerun of 2026-12-19).
cargo +1.95.0 build --release --offline --locked --manifest-path "$y/Cargo.toml" \
    --config "profile.release.package.node115-rocksdb-checkpoint.codegen-units=16"
sandbox=$(mktemp -d "$t/probe.XXXXXXXX")
binary="$t/release/checkpoint-properties"
"$binary" "$sandbox/fixture"
creation=$(find "$t/release/deps" -maxdepth 1 -samefile "$binary")
python3 -B "$y/verify_properties.py" "$t" "$creation"
