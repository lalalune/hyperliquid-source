#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
out=$1
rm -rf "$out"
mkdir -p "$out/obj"
cp -R "$here/harness" "$out/h"
sed -e "s|@SRC@|$root/src|g" "$here/harness/Cargo.toml.in" > "$out/h/Cargo.toml"
RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0 \
    cargo +1.95.0 build --release --offline --locked --manifest-path "$out/h/Cargo.toml" --target-dir "$out/t" 2>&1 | grep -E "^error|Finished"
cp "$out"/t/release/deps/orderbook_rmp_wave3-*.orderbook_rmp_wave3.*-cgu.*.rcgu.o "$out/obj/"
nm -S -C "$out"/obj/*.rcgu.o | grep -E " T .*BookDirect as serde_core::ser::Serialize" || true
