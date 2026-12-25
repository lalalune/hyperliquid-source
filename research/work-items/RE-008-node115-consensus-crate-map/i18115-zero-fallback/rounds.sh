#!/bin/bash
set -euo pipefail
d=$(dirname "$0")
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
objdump -dw -Mintel --start-address=0x595cb30 --stop-address=0x595e5b8 "$b" |
    awk '/^ *595(cb41|cb44|cd20):/ || /^ *595dc(1[c-f]|[2-4].|5[0-6]):/ || /^ *595e0(2[a-f]|[3-5].|60):/'
rustc -V
lib=src/node115-consensus
sha256sum "$lib"/{Cargo.lock,src/proposer.rs}
cargo build --locked --offline --lib --manifest-path "$lib/Cargo.toml"
out=$(mktemp -d)
trap 'rm -f "$out/rounds"; rmdir "$out"' EXIT
rustc --edition=2024 "$d/rounds.rs" -L dependency="$lib/target/debug/deps" \
    --extern node115_consensus="$lib/target/debug/libnode115_consensus.rlib" -o "$out/rounds"
"$out/rounds"
