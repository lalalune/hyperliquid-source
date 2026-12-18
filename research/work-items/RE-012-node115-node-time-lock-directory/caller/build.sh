#!/usr/bin/env bash
set -euo pipefail
out=$(realpath -m "$1")
p=research/work-items/RE-012-node115-node-time-lock-directory/drop
bash "$p/build.sh" "$out"
cd "$out/probe"
sed -i '/^pub fn retain() {/a\    std::hint::black_box(<anyhow::Error as From<std::num::ParseIntError>>::from as *const ());' base/src/fu.rs
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build --release --offline --locked -j4
