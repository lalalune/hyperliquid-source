#!/bin/bash
set -euo pipefail
d=$(dirname "$0")
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
readelf -v | head -1
readelf -wf "$b" | grep ' FDE .*pc=0000000002e19920..0000000002e1a118'
readelf -Wr "$b" | grep -E '^00000000064e(0840|86f0) '
objdump -dw -Mintel --start-address=0x2e19920 --stop-address=0x2e1a118 "$b" |
  awk '/^ *2e199[2-d].:|^ *2e19(e[6-f]|f[0-4]).:/ {sub(/ *<.*/, ""); print}'
lib=src/node115-consensus
rustc -V
sha256sum "$lib"/{Cargo.lock,src/proposer.rs,src/round_progression.rs}
cargo build --locked --offline --lib --manifest-path "$lib/Cargo.toml"
out=$(mktemp -d)
trap 'rm -f "$out/leader"; rmdir "$out"' EXIT
rustc --edition=2024 "$d/leader.rs" -L dependency="$lib/target/debug/deps" \
  --extern node115_consensus="$lib/target/debug/libnode115_consensus.rlib" -o "$out/leader"
"$out/leader"
