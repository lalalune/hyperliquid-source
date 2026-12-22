#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-002-node115-i11387-b
w="$PWD/work/i11387-b"
mkdir -p "$w"
rustc +1.95.0 --edition=2024 --crate-type lib -C opt-level=s --emit=obj "$p/peer.rs" -o "$w/peer.o"
opts=(-j2 --offline --locked --release --manifest-path src/hl-node/Cargo.toml --target-dir "$w" --bin hl-node)
cargo +1.95.0 build "${opts[@]}"
cp "$w/release/hl-node" "$w/base"
cargo +1.95.0 rustc "${opts[@]}" -- -C link-arg="$w/peer.o" -C link-arg=-Wl,-u,configure_peer115 -C link-arg=-lssl -C link-arg=-lcrypto
python3 "$p/compare.py" artifacts/node/115/hl-node work/i11387-b/base work/i11387-b/release/hl-node
