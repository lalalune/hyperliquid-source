#!/bin/sh
set -eu
d=research/work-items/RE-001-node115-first-party-debug-wave1-census
mkdir -p literals literal-control
rustc +1.95.0 --edition=2021 --crate-type=rlib --crate-name=node115_first_party_byte_census \
    -C opt-level=3 -C overflow-checks=yes --emit=obj -o literals/fp.o \
    "$PWD/src/node115-first-party-byte-census/src/lib.rs"
# Preserve the historical placeholder case and build a distinct semantic control.
sed 's/"xxxxxxxxxxxxxxxxxxxxxx"/"struct EvmArchiveBlock"/' "$d/main.rs" >literal-control/main.rs
for mode in literals literal-control; do
    file=$d/main.rs
    if [ "$mode" = literal-control ]; then file=$mode/main.rs; fi
    rustc +1.95.0 --edition=2021 --crate-name fp_debug_w1 -C opt-level=3 \
        -C overflow-checks=yes -C lto=thin -C save-temps -o "$PWD/$mode/fp_debug_w1" "$PWD/$file"
done
