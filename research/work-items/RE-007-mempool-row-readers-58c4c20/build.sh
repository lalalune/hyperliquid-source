#!/usr/bin/env bash
# build.sh DIR [cargo args]: stage the evm harness of RE-008-alt-state-type-decoders in DIR/h, apply roots.patch, build into DIR/t.
# Objects: DIR/t/x86_64-unknown-linux-gnu/release/deps/*.rcgu.o.rcgu.o. Nothing is linked.
set -eu
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../../.." && pwd)
mkdir -p "$1"; dir=$(cd "$1" && pwd); shift
rm -rf "$dir/h"; cp -r "$here/../RE-008-alt-state-type-decoders/harness/evm" "$dir/h"
patch -s -d "$dir/h" -p1 < "$here/roots.patch"
sed -i "s#\"../../../../../src/#\"$root/src/#" "$dir/h/Cargo.toml"
cd "$dir/h"
RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked \
  --target x86_64-unknown-linux-gnu --target-dir "$dir/t" "$@"
rm -f "$dir"/t/x86_64-unknown-linux-gnu/release/deps/*.bc
