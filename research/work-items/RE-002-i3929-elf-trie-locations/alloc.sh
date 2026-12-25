#!/usr/bin/env bash
set -eu
p="$1/alloc"
mkdir -p "$p/src"
cp "$1/bytes/Cargo.lock" "$p/"
cp "$1/bytes/src/main.rs" "$p/src/"
sed 's/tikv-jemallocator = "=0.6.0"/tikv-jemallocator = { version = "=0.6.0", features = ["profiling", "stats"] }/' "$1/bytes/Cargo.toml" >"$p/Cargo.toml"
src=$(cargo +1.95.0 metadata --locked --offline --manifest-path "$p/Cargo.toml" --format-version 1 | python3 -c 'import json,sys,pathlib; p, = [v for v in json.load(sys.stdin)["packages"] if v["name"]=="alloy-trie" and v["version"]=="0.9.5"]; print(pathlib.Path(p["manifest_path"]).parent)')
export CFLAGS=-g0 RUSTFLAGS="--remap-path-prefix=$src=/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-trie" CARGO_INCREMENTAL=0
cargo +1.95.0 rustc --manifest-path "$p/Cargo.toml" --locked --offline --release -j2 --target-dir "$1" -- -Clink-arg=-Wl,--emit-relocs
sha256sum "$1/release/hl_at_probe"
cp "$1/release/hl_at_probe" "$1/allocator"
