#!/bin/sh
set -eu
root=$(cd "$(dirname "$0")/../../../.." && pwd)
out=$(mkdir -p "${1:?usage: build.sh <output-directory>}" && cd "$1" && pwd)
here=$root/research/work-items/RE-010-i3919-exchange-data-inventory/describe
flags="-C save-temps -C symbol-mangling-version=v0"
p=$root/research/work-items/RE-008-alt-pair-contexts
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/RE-008-alt-pair-contexts" RUSTFLAGS="$flags" \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$p/harness/Cargo.toml" || true
p=$root/research/work-items/RE-008-alt-walked-map-decoders
CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_TARGET_DIR="$out/RE-008-alt-walked-map-decoders" RUSTFLAGS="$flags" \
  cargo +1.95.0 build --release --offline --target x86_64-unknown-linux-gnu --manifest-path "$p/harness/Cargo.toml" || true
p=$root/research/work-items/RE-007-node115-serde-field-visitors-2
t=$out/RE-007-node115-serde-field-visitors-2
mkdir -p "$t/home"
(cd "$p/harness" && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$t/target" CARGO_HOME="$t/home" RUSTFLAGS= \
  cargo +1.95.0 rustc -q --release --locked --offline -- --emit=obj)
for o in "$t"/target/release/deps/*.o; do cp "$o" "$t/$(basename "$o" .o).rcgu.o"; done
python3 "$here/extract.py" "$out"
