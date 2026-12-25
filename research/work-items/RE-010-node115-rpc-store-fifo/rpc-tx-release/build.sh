#!/bin/bash
set -eu
a=research/work-items/RE-010-node115-rpc-store-fifo/rpc-tx-release
p=$a/../rpc-key-finish
h=research/work-items/RE-002-node115-alloc-finish-grow64/harness
w=work/i3922/tx
mkdir -p "$w"/{l,b}/src
for part in . l b; do cp "$h/$part/Cargo.toml" "$w/$part/"; done
cp "$p/Cargo.lock" "$w/"
cp src/node115-rpc-store-fifo/{lib,flat}.rs "$w/l/src/"
sed 's/extern crate fifo;/use crate as fifo;/' "$p/../rpc-key-allocation/multi.rs" >> "$w/l/src/lib.rs"
cat "$p/layout.rs" "$a/owned.rs" >> "$w/l/src/lib.rs"
sed '/l::byte/i\        l::owned_tx as *const (),' "$p/main.rs" > "$w/b/src/main.rs"
cd "$w"
RUSTFLAGS="-Csave-temps -Cllvm-args=-inline-threshold=100" cargo build -j4 --locked --offline --release
cargo test -p l --locked --offline --release
