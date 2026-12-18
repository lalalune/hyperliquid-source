#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
p=research/work-items/RE-009-i3910-b-writer-native
export CARGO_HOME="$PWD/work/storage-b/empty" CC=gcc-13
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/work/storage-b/native-build}"
export RUSTFLAGS='-C link-arg=-Wl,--emit-relocs'
rustc +1.95.0 -vV
for variant in native pure; do
  args=()
  if [[ $variant == pure ]]; then args=(--features pure); fi
  cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml" -j4 "${args[@]}"
  python3 -B "$p/verify.py" --capture "$CARGO_TARGET_DIR/release/storage-writer-native" --variant "$variant"
done
