#!/bin/bash
set -eu
p=$(realpath "$(dirname "$0")")
w=$(realpath "$1")
cp -R "$p/../RE-012-node115-node-checkpoint-worker/probe" "$w/probe"
cp -R src/node115-base/vendor/anyhow-1.0.86 "$w/probe/anyhow"
sed -i '/^tikv-jemallocator/d' "$w/probe/hl/Cargo.toml"
main="$w/probe/hl/src/main.rs"
sed -i '/^#\[global_allocator\]/,+1d' "$main"
cat "$p/allocator.rs" >> "$main"
cd "$w"
rustc +1.95.0 --crate-type=lib --emit=obj -O "$p/release.rs" -o release.o
export CARGO_TARGET_DIR="$w/target"
export RUSTFLAGS="-C save-temps -C link-arg=$w/release.o"
cargo +1.95.0 build -j2 --manifest-path probe/Cargo.toml --offline --release
