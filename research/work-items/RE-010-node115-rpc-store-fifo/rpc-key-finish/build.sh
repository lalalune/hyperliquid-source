#!/bin/bash
set -eu
p=research/work-items/RE-010-node115-rpc-store-fifo/rpc-key-finish
h=research/work-items/RE-002-node115-alloc-finish-grow64/harness
w=work/i3922/build
mkdir -p "$w"/{l,b}/src
for part in . l b; do cp "$h/$part/Cargo.toml" "$w/$part/"; done
cp "$p/Cargo.lock" "$w/"
cp src/node115-rpc-store-fifo/{lib,flat}.rs "$w/l/src/"
sed 's/extern crate fifo;/use crate as fifo;/' "$p/../rpc-key-allocation/multi.rs" >> "$w/l/src/lib.rs"
cat "$p/layout.rs" >> "$w/l/src/lib.rs"
cp "$p/main.rs" "$w/b/src/"
cd "$w"
RUSTFLAGS="-Csave-temps -Cllvm-args=-inline-threshold=100" cargo build -j4 --locked --offline --release
