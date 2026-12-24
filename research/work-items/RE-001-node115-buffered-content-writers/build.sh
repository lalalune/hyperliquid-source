#!/bin/bash
# build.sh OUT: one offline ThinLTO build of the harness with rustc 1.95.0; the linker is disabled and nothing is run.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd); out=$(realpath -m "$1"); t=x86_64-unknown-linux-gnu; d=$out/$t/release/deps
export CARGO_INCREMENTAL=0 RUSTFLAGS="-A warnings -C linker=true -C save-temps -C symbol-mangling-version=v0"
CARGO_TARGET_DIR=$out cargo +1.95.0 build -q --release --offline --locked --target $t --manifest-path "$p/harness/Cargo.toml"
# rustc names the final objects of the crate being built with one suffix; census.py reads two.
mkdir -p "$out/objects"
for f in "$d"/content_writer-*.content_writer.*-cgu.*.rcgu.o; do cp "$f" "$out/objects/content_writer_bin-$(basename "$f" | sed 's/.*\.content_writer\.//').rcgu.o"; done
echo "$out/objects"
