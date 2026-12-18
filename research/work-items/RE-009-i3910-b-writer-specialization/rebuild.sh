#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
p=research/work-items/RE-009-i3910-b-writer-specialization
export CARGO_HOME="$PWD/work/storage-b/empty" CC=gcc-13
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/work/storage-b/rebuilt}"
export RUSTFLAGS='-C link-arg=-Wl,--emit-relocs'
for variant in default inline-write; do
  args=()
  if [[ $variant == inline-write ]]; then args=(--features inline-write); fi
  cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml" -j4 "${args[@]}"
  python3 -B "$p/verify.py" --capture "$CARGO_TARGET_DIR/release/storage-upper-writer" --variant "$variant"
done
