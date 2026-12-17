#!/bin/bash
set -eu
dir=$(dirname "$0")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for crate in bincode-fork node115-gossip-response-composed; do
    cargo build --quiet --offline --locked --target-dir "$tmp/$crate" --manifest-path "src/$crate/Cargo.toml"
done
left=$tmp/bincode-fork/debug
right=$tmp/node115-gossip-response-composed/debug
rustc --edition 2024 "$dir/compare.rs" -o "$tmp/compare" \
    -L dependency="$left/deps" -L dependency="$right/deps" \
    --extern node115_daycount_date="$(find "$right/deps" -name "libnode115_daycount_date-*.rlib")" \
    --extern bincode_fork="$left/libbincode_fork.rlib" \
    --extern node115_gossip_response_composed="$right/libnode115_gossip_response_composed.rlib"
"$tmp/compare"
