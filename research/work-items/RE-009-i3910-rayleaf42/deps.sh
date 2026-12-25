#!/usr/bin/env bash
set -euo pipefail
out=$(realpath -m "$1")
top=research/work-items
export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
for item in blake3 chrono; do
  case "$item" in
    blake3) x=$top/RE-010-node115-l1-shared-hash-byte-matches/harness ;;
    chrono) x=$top/RE-002-node115-iso-calendar-date/reference ;;
  esac
  sha256sum "$x"/Cargo.{toml,lock}
  cargo +1.95.0 build --release --offline --locked --lib --manifest-path "$x"/Cargo.toml \
    -p "$item" --target-dir "$out/$item"
  (cd "$out/$item/release"; sha256sum lib"$item".rlib)
done
