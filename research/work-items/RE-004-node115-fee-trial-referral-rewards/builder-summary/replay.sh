#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
b=artifacts/node/115/hl-node
m=src/node115-fees
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" research/work-items/vaults-base-conversion-115/amount-grid.tsv "$m"/{Cargo.lock,src/{perp_summary,lifecycle,vlm/table_fold}.rs,tests/builder_balance.rs}
rustc -V; cargo -V; objdump --version | head -1
readelf -wf "$b" | grep -E 'pc=0*(55f43a0|4716be0|44e9f40|3beb980|448b800|37c5ba0|3c1a510)'
readelf -Wr "$b" | grep -E '^0*(64e6d20|64e95d8|64e7e90|64fda80) '
dump() {
 objdump -d -Mintel -w --start-address="$1" --stop-address="$2" "$b" | sed -En 's/ <.*//; /^ [[:xdigit:]]+:/p'
}
dump 0x55f43a0 0x55f4496
dump 0x55f4536 0x55f457f
dump 0x3c1a5e5 0x3c1a615
dump 0x44e9f40 0x44e9f8d
dump 0x3beb980 0x3bebd62 | grep -E 'rsi\+|r9\+|call|imul|jo |0x2710|0x20\]|0x14\]|0x1c\]|0x88\]|\[rsp\]|\[rdi\]|0x346d'
dump 0x448b800 0x448b967 | grep -E 'imul|jo |js |cmp|div|add |\[r12|\[rbx'
dump 0x37c5ba0 0x37c5dc4 | grep -E 'shl|0x2c|0x32[028]'
tmp=$(mktemp -d)
trap 'rm -f "$tmp/grid"; rmdir "$tmp"' EXIT
for profile in debug release; do
 flags=()
 if [[ $profile == release ]]; then flags=(--release); fi
 cargo build -q --locked --offline --manifest-path "$m/Cargo.toml" "${flags[@]}"
 cargo test -q --locked --offline --manifest-path "$m/Cargo.toml" "${flags[@]}" --test builder_balance -- --nocapture --test-threads=1 | grep -oE 'B [0-9]+ -?[0-9]+ [[:xdigit:]]+'
 lib="$m/target/$profile"
 rustc --edition 2024 "$p/grid.rs" -L dependency="$lib/deps" --extern node115_fees="$lib/libnode115_fees.rlib" -o "$tmp/grid"
 echo "$profile"
 "$tmp/grid"
done
