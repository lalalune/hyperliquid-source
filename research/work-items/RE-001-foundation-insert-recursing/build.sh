#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
items=research/work-items
for mode in a b control layout; do
    out=$1/$mode
    mkdir -p "$out/base/src/l1_map"
    cp "$items/RE-001-foundation-entry-2dba5e0/allocator.rs" "$out/"
    cp "$items/RE-001-node115-foundation-l1map-insert-calls/src/l1_map/"{entry,mod}.rs "$out/base/src/l1_map/"
    (cd "$out" && python3 -) < "$items/RE-001-foundation-insert-2dc2a60/borrow.py"
    sed -n '1,/^#\[cfg(priority)\]/ { /^#\[cfg(priority)\]/!p; }' \
        "$items/RE-001-foundation-insert-2dc17f0/main.rs" > "$out/main.rs"
    sed -n '1,/^#\[unsafe(no_mangle)\]/ { /include!/d; /^#\[unsafe(no_mangle)\]/!p; }' \
        "$items/RE-001-foundation-bulk-cleanups/record.rs" >> "$out/main.rs"
    cat >> "$out/main.rs" <<'RS'
fn main() {
    black_box(l1_map::L1Map::<u64, Record>::insert as *const ());
    black_box(std::ptr::drop_in_place::<Record> as unsafe fn(*mut _));
}
RS
    if [[ $mode == layout ]]; then
        cp "$items/RE-001-foundation-insert-2dc17f0/main.rs" "$out/main.rs"
    fi
    limit=100
    if [[ $mode == control ]]; then limit=10; fi
    taskset -c 0-4 rustc +1.95.0 -Adead-code --edition=2024 -Copt-level=3 -Coverflow-checks=yes \
        -Csymbol-mangling-version=v0 -Cembed-bitcode=yes --crate-type=rlib \
        "$items/RE-001-foundation-record-drop/share.rs" -o "$out/libshare.rlib"
    (cd "$out" && taskset -c 0-4 rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu \
        -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=256 -Csymbol-mangling-version=v0 \
        -Clto=thin -Clinker=true -Cllvm-args=-import-instr-limit="$limit" \
        --emit=obj --crate-name=probe --cfg record --extern share=libshare.rlib main.rs)
done
