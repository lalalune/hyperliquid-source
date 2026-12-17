#!/usr/bin/env bash
# Usage: build.sh OUT_DIR. Builds the probe with three codegen-unit layouts. Nothing is run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
for profile in default node1 clap32; do
  tree="$out/$profile"
  rm -rf "$tree/probe"
  mkdir -p "$tree"
  cp -r "$here/probe" "$tree/probe"
  case $profile in
    node1) printf "\n[profile.release.package.node]\ncodegen-units = 1\n" >> "$tree/probe/Cargo.toml" ;;
    clap32) printf "\n[profile.release.package.clap]\ncodegen-units = 32\n" >> "$tree/probe/Cargo.toml" ;;
  esac
  (cd "$tree/probe" && CARGO_TARGET_DIR="$tree/target" RUSTFLAGS="-Clink-arg=-Wl,--emit-relocs" \
    cargo +1.95.0 build --release --locked)
  cp "$tree/target/release/hl" "$out/hl-$profile"
done
