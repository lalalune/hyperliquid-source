#!/usr/bin/env bash
# Build the patched JSON state harness into DIR (a directory outside any Cargo workspace); objects are in DIR/target/release/deps.
# Cargo's default of 16 codegen units puts the same reader next to other bodies and expands its error paths, so 12 are used here.
set -eu
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../../.." && pwd); mkdir -p "$1"; d=$(cd "$1" && pwd)
rm -rf "$d/harness"; cp -r "$here/../RE-001-node115-vendored-p05-json-access/harness" "$d/harness"
patch -s -p1 -d "$d/harness" < "$here/harness.patch"
sed -i -e "s#path = \"\.\./\.\./\.\./\.\./src/#path = \"$root/src/#" -e "s#path = \"\.\./\.\./#path = \"$root/research/work-items/#" "$d/harness/Cargo.toml"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C codegen-units=12" CARGO_INCREMENTAL=0
cargo +1.95.0 build --release --offline --locked --features second --manifest-path "$d/harness/Cargo.toml" --target-dir "$d/target"
