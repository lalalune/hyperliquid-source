#!/usr/bin/env bash
set -eu
dir="$1"
[[ "$dir" =~ ^work/[a-zA-Z0-9_-]+$ ]]
mkdir "$dir"
cp -r research/work-items/RE-004-node115-priv-qty-visitors/harness "$dir/probe"
sed -i "s|../../../../src/|$PWD/src/|g;s|../../RE-001-|$PWD/research/work-items/RE-001-|g" "$dir/probe/Cargo.toml"
sed -i 's/, "", stringify!/, SUFFIX, stringify!/g' "$dir/probe/l/src/lib.rs"
echo 'const SUFFIX: &str = "";' >>"$dir/probe/l/src/lib.rs"
sed -i 's/tikv-jemallocator = "=0.6.0"/tikv-jemallocator = { version = "=0.6.0", features = ["profiling", "stats"] }/' "$dir/probe/b/Cargo.toml"
export RUSTFLAGS="-C symbol-mangling-version=v0"
CARGO_INCREMENTAL=0 cargo +1.95.0 rustc --offline --locked --release --manifest-path "$dir/probe/b/Cargo.toml" -j2 --target-dir "$dir/out" -- -Csave-temps -Clink-arg=-Wl,--emit-relocs
