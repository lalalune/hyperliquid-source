#!/bin/bash
set -eu
root=$PWD
mkdir -p "$1"
cd "$1"
compiler=(rustc +1.95.0 --target x86_64-unknown-linux-gnu)
"${compiler[@]}" --version
"${compiler[@]}" --edition=2024 --crate-name node115_compact_five --crate-type rlib -O -Cembed-bitcode=yes "$root/src/node115-execution-projection/compact-five/src/lib.rs"
cat >payload.rs <<'RS'
extern crate node115_compact_five;
use node115_compact_five::PACKED_ROW_BYTES;
pub struct Compact(pub Vec<[u8; PACKED_ROW_BYTES]>, pub usize);
pub fn retain(x: std::sync::Arc<Compact>) { drop(x) }
RS
"${compiler[@]}" --crate-type rlib -O -Cembed-bitcode=yes --extern node115_compact_five=libnode115_compact_five.rlib payload.rs
cp "$root/research/work-items/RE-001-i3906-arc-stores/probe.rs" .
"${compiler[@]}" --edition=2021 --extern payload=libpayload.rlib -L dependency=. --crate-type bin --emit=obj -Copt-level=3 -Coverflow-checks=true -Clto=thin -Ccodegen-units=16 -Csymbol-mangling-version=v0 -Cllvm-args=-inline-instr-cost=7 -Csave-temps probe.rs
