#!/usr/bin/env bash
# build.sh DIR: stage the vendored-p05 JSON harness in DIR/h, apply fields.patch, build it into DIR/t. Objects: DIR/t/release/deps
set -eu
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../../.." && pwd)
mkdir -p "$1"; dir=$(cd "$1" && pwd)
rm -rf "$dir/h"; cp -r "$here/../RE-001-node115-vendored-p05-json-access/harness" "$dir/h"
patch -s -d "$dir/h" -p1 < "$here/fields.patch"
sed -i "s#\"../../../../src/#\"$root/src/#; s#\"../../RE-001-#\"$root/research/work-items/RE-001-#" "$dir/h/Cargo.toml"
RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked \
  --features second --manifest-path "$dir/h/Cargo.toml" --target-dir "$dir/t"
rm -f "$dir"/t/release/deps/*.bc
