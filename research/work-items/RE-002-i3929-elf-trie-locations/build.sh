#!/usr/bin/env bash
set -eu
p=research/work-items/RE-002-i3929-alloy-trie-census/harness
src=$(cargo +1.95.0 metadata --locked --offline --manifest-path "$p/Cargo.toml" --format-version 1 | python3 -c 'import json,sys,pathlib; p, = [v for v in json.load(sys.stdin)["packages"] if v["name"]=="alloy-trie" and v["version"]=="0.9.5"]; print(pathlib.Path(p["manifest_path"]).parent)')
export CFLAGS=-g0 RUSTFLAGS="--remap-path-prefix=$src=/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-trie" CARGO_INCREMENTAL=0
cargo +1.95.0 rustc --manifest-path "$p/Cargo.toml" --locked --offline --release -j2 --target-dir "$1" -- -Clink-arg=-Wl,--emit-relocs
sha256sum "$1/release/hl_at_probe"
cp "$1/release/hl_at_probe" "$1/base"
mkdir -p "$1/extra/src"
cp "$p"/Cargo.{toml,lock} "$1/extra/"
cp "$(dirname "$0")/probe.rs" "$1/extra/src/main.rs"
CARGO_PROFILE_RELEASE_OPT_LEVEL=0 cargo +1.95.0 rustc --manifest-path "$1/extra/Cargo.toml" --locked --offline --release -j2 --target-dir "$1" -- -Clink-arg=-Wl,--emit-relocs
cp "$1/release/hl_at_probe" "$1/o0"
sha256sum "$1/o0"
