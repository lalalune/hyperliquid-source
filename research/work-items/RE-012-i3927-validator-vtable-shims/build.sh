#!/usr/bin/env bash
# Usage: build.sh OUT_DIR. Builds the StructOpt probe of RE-012-node115-cli-structopt-derive
# with the `node` crate in one codegen unit (its `node1` layout) and copies the linked
# probe to OUT_DIR/hl-node1. Offline and locked. Nothing is run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
rm -rf "$out/probe"
cp -r "$root/research/work-items/RE-012-node115-cli-structopt-derive/probe" "$out/probe"
printf "\n[profile.release.package.node]\ncodegen-units = 1\n" >> "$out/probe/Cargo.toml"
rustc +1.95.0 --version
(cd "$out/probe" && CARGO_TARGET_DIR="$out/target" RUSTFLAGS="-Clink-arg=-Wl,--emit-relocs" \
  cargo +1.95.0 build --release --locked --offline -q)
cp "$out/target/release/hl" "$out/hl-node1"
sha256sum "$out/hl-node1"
