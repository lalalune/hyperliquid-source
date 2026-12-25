#!/usr/bin/env bash
# Usage: build.sh OUT_DIR. Builds the probe with three codegen-unit layouts. Nothing is run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
for profile in default node1 clap32 safe; do
  tree="$out/$profile"
  rm -rf "$tree/probe"
  mkdir -p "$tree"
  cp -r "$here/probe" "$tree/probe"
  case $profile in
    node1) printf "\n[profile.release.package.node]\ncodegen-units = 1\n" >> "$tree/probe/Cargo.toml" ;;
    clap32) printf "\n[profile.release.package.clap]\ncodegen-units = 32\n" >> "$tree/probe/Cargo.toml" ;;
    safe)
      sed -i "18s/^.\[structopt(version = BUILD)\]$/#[structopt(name = \"hl-node\", version = BUILD)]/" "$tree/probe/node/src/hl_node.rs"
      grep -q "name = .hl-node." "$tree/probe/node/src/hl_node.rs"
      cp "$here/safe-main.rs" "$tree/probe/hl/src/main.rs" ;;
  esac
  (cd "$tree/probe" && CARGO_TARGET_DIR="$tree/target" RUSTFLAGS="-Clink-arg=-Wl,--emit-relocs" \
    cargo +1.95.0 build --release --locked)
  cp "$tree/target/release/hl" "$out/hl-$profile"
done
