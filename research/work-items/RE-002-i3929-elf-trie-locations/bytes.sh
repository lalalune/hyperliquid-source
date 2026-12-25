#!/usr/bin/env bash
set -eu
base=research/work-items/RE-002-i3929-alloy-trie-census/harness
p="$1/bytes"
mkdir -p "$p/src"
cp "$base"/Cargo.{toml,lock} "$p/"
cp "$base/src/main.rs" "$p/src/"
cargo +1.95.0 update --offline --manifest-path "$p/Cargo.toml" -p bytes --precise 1.11.1
echo "b88a8ff3cda562c3d6b0acc849af4d879f8abf97b1624ef00a15eebad75d2be2  $p/Cargo.lock" | sha256sum -c -
src=$(cargo +1.95.0 metadata --locked --offline --manifest-path "$p/Cargo.toml" --format-version 1 | python3 -c 'import json,sys,pathlib; p, = [v for v in json.load(sys.stdin)["packages"] if v["name"]=="alloy-trie" and v["version"]=="0.9.5"]; print(pathlib.Path(p["manifest_path"]).parent)')
export CFLAGS=-g0 RUSTFLAGS="--remap-path-prefix=$src=/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-trie" CARGO_INCREMENTAL=0
cargo +1.95.0 rustc --manifest-path "$p/Cargo.toml" --locked --offline --release -j2 --target-dir "$1" -- -Clink-arg=-Wl,--emit-relocs
sha256sum "$1/release/hl_at_probe"
cp "$1/release/hl_at_probe" "$1/older"
