#!/usr/bin/env bash
set -euo pipefail
out=${1:?new output below work/}
[[ $out == work/* && ! -e $out ]]
export CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13 CARGO_BUILD_JOBS=3
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml \
  --bin indented -- -Ccodegen-units=10
