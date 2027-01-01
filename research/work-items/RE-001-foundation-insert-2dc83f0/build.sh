#!/bin/bash
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != negative ]; }; then
    echo "usage: $0 <arg1> [negative]" >&2
    exit 2
fi
p=$(dirname "$0")
for mode in tag vectors; do
    dir=$1/$mode
    mkdir -p "$dir/base/src/l1_map"
    cp "$p/main.rs" "$p/../RE-001-foundation-entry-2dba5e0/allocator.rs" "$dir/"
    cp "$p/../RE-001-node115-foundation-l1map-insert-calls/src/l1_map/"{entry,mod}.rs "$dir/base/src/l1_map/"
    if [[ ${2:-} != negative ]]; then
        (cd "$dir" && python3 -) < "$p/../RE-001-foundation-insert-2dc2a60/borrow.py"
    fi
    (cd "$dir" && rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu \
        -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=256 -Csymbol-mangling-version=v0 \
        -Csave-temps -Clto=thin -Clink-arg=-Wl,--unresolved-symbols=ignore-all \
        --crate-name=probe --cfg "$mode" main.rs)
done
