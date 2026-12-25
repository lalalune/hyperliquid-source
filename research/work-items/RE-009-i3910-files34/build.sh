#!/usr/bin/env bash
# Rebuild three original independently authored projections. No probe runs.
set -euo pipefail
w=$PWD/research/work-items/RE-009-node115
mkdir -p "$1"
out=$(cd "$1" && pwd)
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1
export CARGO_TARGET_DIR=$out RUSTFLAGS="-C save-temps"
rustc -vV
cargo -V
for case in checkpoint-listing checkpoint-publication file-utils; do
  manifest="$w-$case/Cargo.toml"
  flags=(--offline --locked --release --manifest-path "$manifest" -j 1)
  echo "== $case =="
  case "$case" in
    checkpoint-listing) cargo build "${flags[@]}"; exe=checkpoint-listing ;;
    checkpoint-publication) cargo rustc "${flags[@]}" --bin publish-checkpoint -- -Ccodegen-units=16
      exe=publish-checkpoint ;;
    file-utils) cargo build "${flags[@]}"; exe=app ;;
  esac
  sha256sum "$out/release/$exe"
done
