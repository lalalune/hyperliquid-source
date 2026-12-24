#!/bin/bash
# Usage: build.sh OUTPUT. Two equal builds per probe (a, b) and controls. Nothing built here is run.
set -eu
p=$(dirname "$0")
items=research/work-items
# name source units import-limit options
while read -r mode source units limit opts; do
    out=$1/$mode
    mkdir -p "$out/base/src/l1_map"
    cp "$items/RE-001-foundation-entry-2dba5e0/allocator.rs" "$out/"
    cp "$p/$source.rs" "$out/main.rs"
    cp "$items/RE-001-node115-foundation-l1map-insert-calls/src/l1_map/"{entry,mod}.rs "$out/base/src/l1_map/"
    (cd "$out" && python3 -) < "$items/RE-001-foundation-insert-2dc2a60/borrow.py"
    # shellcheck disable=SC2086
    (cd "$out" && rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu \
        -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units="$units" -Csymbol-mangling-version=v0 \
        -Clto=thin -Clinker=true -Cllvm-args=-import-instr-limit="$limit" \
        --emit=obj --crate-name=probe $opts main.rs) < /dev/null
done <<'MODES'
digest-a digest 2 100
digest-b digest 2 100
digest-second digest 2 100 --cfg second
digest-units4 digest 4 100
digest-units16 digest 16 100
address-a address 4 120
address-b address 4 120
address-limit100 address 4 100
address-units2 address 2 120
address-units5 address 5 120
MODES
