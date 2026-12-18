#!/bin/bash
set -eu
# Run at the repository root, with a fresh work directory per label.
src=research/work-items/RE-008-alt-state-type-decoders/harness/state
dst="work/$1/probes/default/state"
test ! -e "$dst"
mkdir -p "$(dirname "$dst")"
cp -R "$src" "$dst"
if [ "$1" != tracker3-control ]; then
    file="$dst/l/src/exch.rs"
    test "$(grep -Fc 'SeqMap(IndexMap::with_hasher(S::default()))' "$file")" = 1
    sed -i 's/SeqMap(IndexMap::with_hasher(S::default()))/SeqMap(IndexMap::default())/' "$file"
fi
export CARGO_TARGET_DIR="$PWD/work/$1"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true"
cd "$dst"
cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu -j3
