#!/usr/bin/env bash
set -eu
base=research/work-items/RE-005-vote-x-511f170
bash "$base/build.sh" vx71
# Repeat in a fresh target directory with exactly the same input paths.
export CARGO_BUILD_JOBS=5 CARGO_TARGET_DIR="$PWD/work/vx71repeat/build" RUSTFLAGS='-C save-temps'
test ! -e "$CARGO_TARGET_DIR"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path work/vx71/tree/harness/Cargo.toml --bin alt-action-harness -- -Ccodegen-units=3
bash "$base/build.sh" vx71b
bash "$base/build.sh" vx71c control
