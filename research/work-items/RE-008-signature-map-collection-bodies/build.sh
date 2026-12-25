#!/usr/bin/env bash
# build.sh DIR: stage the p05 JSON harness in DIR/h with the newtype-reader fields.patch and roots.rs, build it into DIR/t. Objects: DIR/t/release/deps
set -eu
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../../.." && pwd)
mkdir -p "$1"; dir=$(cd "$1" && pwd)
rm -rf "$dir/h"; cp -r "$here/../RE-001-node115-vendored-p05-json-access/harness" "$dir/h"
patch -s -d "$dir/h" -p1 < "$here/../RE-008-staking-json-newtype-readers/fields.patch"
sed -i "s#\"../../../../src/#\"$root/src/#; s#\"../../RE-001-#\"$root/research/work-items/RE-001-#" "$dir/h/Cargo.toml"
cp "$here/roots.rs" "$dir/h/l/src/mine.rs"
for f in "$dir"/h/l/src/*.rs; do sed -i -E 's/^(type|fn|enum|struct) /pub \1 /' "$f"; done
sed -i 's/^pub mod small;/pub mod small;\npub mod mine;/; s/^    small::run(b);/    small::run(b);\n    mine::run(b);/' "$dir/h/l/src/lib.rs"
grep -q 'mine::run' "$dir/h/l/src/lib.rs"
RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked \
  --features second --manifest-path "$dir/h/Cargo.toml" --target-dir "$dir/t"
rm -f "$dir"/t/release/deps/*.bc
