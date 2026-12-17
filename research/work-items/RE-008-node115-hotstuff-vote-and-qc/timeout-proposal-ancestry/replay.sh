#!/bin/bash
set -euo pipefail
d=$(dirname "$0")
s=src/node115-consensus
cargo build --offline --locked --manifest-path "$s/Cargo.toml"
tmp=$(mktemp -d)
trap 'rm -f "$tmp/compare"; rmdir "$tmp"' EXIT
rustc --edition=2024 -O "$d/compare.rs" -L "dependency=$s/target/debug/deps" \
  --extern "node115_consensus=$s/target/debug/libnode115_consensus.rlib" -o "$tmp/compare"
"$tmp/compare" | diff - "$d/compare.log"
python3 "$d/trace.py" | diff - "$d/trace.log"
