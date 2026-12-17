#!/usr/bin/env bash
# Build only the serializer harness. Never run the image or the harness.
set -eu
export CARGO_TARGET_DIR="$PWD/${1:?supply a fresh directory below work/}"
[[ $1 == work/* && ! -e $CARGO_TARGET_DIR ]]
export CARGO_BUILD_JOBS=5 RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml \
    --bin alt-action-harness -- -Ccodegen-units=10
