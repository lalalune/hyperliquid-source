#!/usr/bin/env bash
# Usage: build.sh OUT_DIR [node1|default]. Builds the StructOpt probe of RE-012-node115-cli-structopt-derive
# and copies the linked probe to OUT_DIR/hl-<layout>. node1 (the default argument) puts the `node` crate in one
# codegen unit (the probe packet's `node1` layout); default leaves the probe's Cargo profile unchanged.
# Offline and locked. Nothing is run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
layout=${2:-node1}
rm -rf "$out/probe"
cp -r "$root/research/work-items/RE-012-node115-cli-structopt-derive/probe" "$out/probe"
case $layout in
  node1) printf "\n[profile.release.package.node]\ncodegen-units = 1\n" >> "$out/probe/Cargo.toml" ;;
  default) ;;
  *) echo "unknown layout $layout" >&2; exit 2 ;;
esac
rustc +1.95.0 --version
(cd "$out/probe" && CARGO_TARGET_DIR="$out/target" RUSTFLAGS="-Clink-arg=-Wl,--emit-relocs" \
  cargo +1.95.0 build --release --locked --offline -q)
cp "$out/target/release/hl" "$out/hl-$layout"
sha256sum "$out/hl-$layout"
