#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
p=research/work-items/RE-009-i3910-b-writer-abi
export CARGO_HOME="$PWD/work/storage-b/empty" CC=gcc-13
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/work/storage-b/rebuilt}"
export RUSTFLAGS='-C link-arg=-Wl,--emit-relocs'
rm -f "$p/records.json"
rustc +1.95.0 -vV
for variant in unit return-self return-self-cgu1 return-self-cgu8 return-self-cgu32; do
  args=()
  export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
  if [[ $variant != unit ]]; then args=(--features return-self); fi
  if [[ $variant == *-cgu* ]]; then export CARGO_PROFILE_RELEASE_CODEGEN_UNITS="${variant##*-cgu}"; fi
  cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml" -j4 "${args[@]}"
  python3 -B "$p/verify.py" --capture "$CARGO_TARGET_DIR/release/storage-writer-abi" --variant "$variant"
done
