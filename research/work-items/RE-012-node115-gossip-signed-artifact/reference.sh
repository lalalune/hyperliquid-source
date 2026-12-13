#!/bin/bash
set -euo pipefail
d=${1:-work/runtime-gossip-115}
ref="$d/state-vectors/release/deps"
lib=("$ref"/libblake3-*.rlib)
[[ ${#lib[@]} == 1 && -f ${lib[0]} ]]
rustc +1.95.0 --edition 2024 -O -L "dependency=$ref" --extern "blake3=${lib[0]}" \
    -o "$d/signed-reference" - <<'RS'
fn main() {
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut std::io::stdin(), &mut bytes).unwrap();
    println!("{}", blake3::hash(&bytes));
}
RS
