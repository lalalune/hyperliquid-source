#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
base=research/work-items/RE-002-i3929-alloy-trie-census/harness
d=$1
mkdir -p "$d/input/src"
echo "3d692d0a4545cc542eeb3442a4cc92c27c5f4ff9cb8ded56ffa08fa4c9eef89b  $base/Cargo.lock" | sha256sum -c -
echo "9bd4df23d086da061f1cd8806bd9408a7fb9364c3c2ac2ed22c1a60b2dcbffc8  $base/Cargo.toml" | sha256sum -c -
cp "$base"/Cargo.{toml,lock} "$d/input/"
cp "$here/main.rs" "$d/input/src/"
args=(--manifest-path "$d/input/Cargo.toml" --offline)
cargo +1.95.0 update "${args[@]}" -p const-hex --precise 1.14.0
echo "2adccc91eddeeac8b161285bbf404a8ad484253a620b3aa22e99a396be9a73b6  $d/input/Cargo.lock" | sha256sum -c -
if test "${2:-}" != control; then
    cargo +1.95.0 update "${args[@]}" -p bytes --precise 1.11.1
    echo "12c8319587f49b59913398aacb01733154d138bbc3c8091a0fc816ba85a02f66  $d/input/Cargo.lock" | sha256sum -c -
fi
src=$(echo "$HOME"/.cargo/registry/src/*/alloy-trie-0.9.5)
test -f "$src/src/proof/retainer.rs"
CFLAGS=-g0 RUSTFLAGS="-C save-temps --remap-path-prefix=$src=/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-trie" \
    cargo +1.95.0 build "${args[@]}" --locked --release -j4 --target-dir "$d"
if test "${2:-}" != control; then
    deps="$d/release/deps"
    trie=("$deps"/liballoy_trie-*.rlib)
    rlp=("$deps"/liballoy_rlp-*.rlib)
    test "${#trie[@]}" = 1 && test "${#rlp[@]}" = 1 || exit 1
    rustc +1.95.0 --edition=2021 --emit=obj -Coverflow-checks=yes -Copt-level=0 \
        -L "dependency=$deps" --extern "alloy_trie=$trie" --extern "alloy_rlp=$rlp" \
        "$here/leaf.rs" -o "$d/leaf.o"
fi
