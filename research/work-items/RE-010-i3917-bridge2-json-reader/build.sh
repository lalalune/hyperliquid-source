#!/bin/sh
# build.sh OUT: clean build with 12 codegen units; keeps the post-ThinLTO objects in OUT/units12
set -e
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; out=$(cd "$1" && pwd)
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out/target RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
cd "$here/harness"
for u in units12; do
  cargo +1.95.0 build --profile $u --features second --offline --locked -p alt_trading_json_decode_bin
  mkdir -p "$out/$u"; mv "$out/target/$u/deps/"*.rcgu.o.rcgu.o "$out/$u/"; rm -rf "$out/target/$u"
done
