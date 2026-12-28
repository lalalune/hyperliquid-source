#!/usr/bin/env bash
# Compile the three existing #115 probes without running them.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
src="$here/../RE-001-node115-foundation"
mkdir "$1"
out=$(realpath "$1")
export CARGO_BUILD_JOBS=4
rustc +1.95.0 -Vv
RUSTFLAGS=-Csave-temps cargo +1.95.0 build --locked --offline --release \
    --manifest-path "$src-boxed-file-reader/probe/Cargo.toml" --target-dir "$out/reader"
bash "$src-remove-dir-if-dir/build.sh" "$out/rd16" 16
dep=$out/reader/release/deps
mkdir "$out/listing"
rustc +1.95.0 --crate-name faprobe --edition=2024 -C opt-level=3 -C overflow-checks=yes \
    -C relocation-model=pie -C codegen-units=1 -C lto=thin -C save-temps -Clinker=true \
    --out-dir "$out/listing" -L "dependency=$dep" --extern "anyhow=$(echo "$dep"/libanyhow-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$dep"/libtikv_jemallocator-*.rlib)" "$src-listing/main.rs"
