#!/usr/bin/env bash
set -eu
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
export CARGO_TARGET_DIR="$PWD/${1:?use a new directory in work/}"
[[ $1 == work/* && ! -e $CARGO_TARGET_DIR ]]
case "${2:-action}" in
  action) wave=thinlto ;;
  du) wave=wave4 ;;
  *) exit 2 ;;
esac
cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu \
  --manifest-path research/work-items/RE-001-node115-first-party-serde-$wave-census/harness/Cargo.toml
