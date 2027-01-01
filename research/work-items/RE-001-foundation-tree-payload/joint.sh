#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=$(dirname "$0")
items=research/work-items
args=(taskset -c 0-4 rustc +1.95.0 --remap-path-prefix="$PWD"=. --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Adead-code)
for mode in a b control; do
    out="$1/$mode"
    mkdir -p "$out"
    cp "$items/RE-001-foundation-map-promotion/jem.rs" "$out/"
    sed '/pub fn record_drop() {/a\    black_box(std::ptr::drop_in_place::<Vec<(u64, Record)>> as unsafe fn(*mut _));' "$p/app.rs" >"$out/app.rs"
    echo "#[path=\"$PWD/src/node115-base/src/l1_map.rs\"] mod l1_map;" >>"$out/app.rs"
    sed -n '/^use l1_map/,$p' "$items/RE-002-node115-alloc-ring-row-units/probe.rs" |
        sed -e '/^#\[derive/,/^type K = KEY;$/c\type K = u64;' -e 's/type V = VAL;/type V = Record;/' \
            -e 's/^fn main() {/#[unsafe(no_mangle)] pub fn roots() {/' >>"$out/app.rs"
    threshold=270
    if [[ $mode == control ]]; then threshold=225; fi
    "${args[@]}" -Cembed-bitcode=yes --crate-type=rlib "$items/RE-001-foundation-record-drop/share.rs" -o "$out/libshare.rlib"
    "${args[@]}" --extern share="$out/libshare.rlib" --crate-name=p --crate-type=cdylib \
        -Clto=thin -Clinker=true --emit=obj --out-dir "$out" -Ccodegen-units=3 \
        -Cllvm-args=-import-instr-limit=100 -Cllvm-args=-inline-threshold="$threshold" "$out/app.rs"
done

# Separate caller of the tuple destructor with the record-drop head boundary.
for mode in a b control; do
    out="$1/tuple/$mode"
    mkdir -p "$out"
    cp "$items/RE-001-foundation-map-promotion/jem.rs" "$out/"
    sed '/pub fn record_drop() {/a\    black_box(std::ptr::drop_in_place::<Vec<(u64, Record)>> as unsafe fn(*mut _));' \
        "$items/RE-001-foundation-record-drop/app.rs" >"$out/app.rs"
    limit=100
    if [[ $mode == control ]]; then limit=10; fi
    "${args[@]}" --extern share="$1/$mode/libshare.rlib" --crate-name=p --crate-type=cdylib \
        -Clto=thin -Clinker=true --emit=obj --out-dir "$out" -Ccodegen-units=3 \
        -Cllvm-args=-import-instr-limit="$limit" "$out/app.rs"
done
