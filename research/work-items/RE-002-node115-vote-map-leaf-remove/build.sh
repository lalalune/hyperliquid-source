#!/usr/bin/env bash
# build.sh WORKDIR : compile the probe with 2 codegen units and keep the post-LTO objects. Nothing is run.
set -euo pipefail
export CARGO_BUILD_JOBS=5 CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps"
p=$(cd "$(dirname "$0")" && pwd)
sha256sum -c --quiet "$p/inputs.sha256"
mkdir -p "$1"
w=$(cd "$1" && pwd)
old=research/work-items/RE-001-i3917-bridge-retain-predicates/probe
mkdir -p "$w/probe/src" "$w/leaf2"
cp -r "$old/base" "$old/support" "$w/probe/"
cp "$p/harness/base.rs" "$w/probe/base/src/lib.rs"
sed -i "s@\"[./]*/src/node115-base@\"$PWD/src/node115-base@" "$w"/probe/{base,support}/Cargo.toml
sed "s@\"SRC@\"$PWD/src@;s@\"PROBE@\"$w/probe@" "$p/harness/probe.toml" > "$w/probe/Cargo.toml"
cp "$p/harness/probe.lock" "$w/probe/Cargo.lock"
cp "$p/harness/main.rs" "$w/probe/src/main.rs"
cargo +1.95.0 rustc --release --offline --locked --manifest-path "$w/probe/Cargo.toml" --target-dir "$w/target" \
    2> "$w/log" || { tail -20 "$w/log"; exit 1; }
cp "$w"/target/release/deps/rt-*.rcgu.o "$w/leaf2/"
rm -rf "$w/target"
