#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
items=research/work-items
out=$1
mkdir -p "$out/base/src/l1_map"
cp "$items/RE-001-foundation-entry-2dba5e0/allocator.rs" "$out/"
cp "$items/RE-001-node115-foundation-l1map-insert-calls/src/l1_map/"{entry,mod}.rs "$out/base/src/l1_map/"
(cd "$out" && python3 -) < "$items/RE-001-foundation-insert-2dc2a60/borrow.py"
cp "${3:-$p/bulk.rs}" "$out/main.rs"
(cd "$out" && rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu \
    -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units="${4:-4}" -Csymbol-mangling-version=v0 \
    -Clto=thin -Clinker=true -Cllvm-args=-import-instr-limit="${2:-120}" \
    --emit=obj --crate-name=probe main.rs)
