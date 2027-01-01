#!/bin/bash
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != negative ] && [ "$2" != swapped ]; }; then
    echo "usage: $0 <arg1> [negative|swapped]" >&2
    exit 2
fi
p=$(dirname "$0")
for mode in priority record vector; do
    if [[ ${2:-} == swapped && $mode != priority ]]; then continue; fi
    dir=$1/$mode
    mkdir -p "$dir/base/src/l1_map"
    cp "$p/main.rs" "$p/../RE-001-foundation-entry-2dba5e0/allocator.rs" "$dir/"
    cp "$p/../RE-001-node115-foundation-l1map-insert-calls/src/l1_map/"{entry,mod}.rs "$dir/base/src/l1_map/"
    if [[ ${2:-} != negative || $mode == priority ]]; then
        (cd "$dir" && python3 -) < "$p/../RE-001-foundation-insert-2dc2a60/borrow.py"
        if [[ $mode == priority && ${2:-} != negative ]]; then
            if [[ ${2:-} == swapped ]]; then
                sed -i 's/^        entry.get_mut();$/        entry.get();/' "$dir/base/src/l1_map/entry.rs"
            else
                # The old priority value fits in one word. Read it before writing.
                sed -i -e 's/insert(\&mut self, value: V) -> V {/insert(\&mut self, value: V) -> V where V: Copy {/' \
                    -e 's/std::mem::replace(self.get_mut(), value)/let previous = *self.get(); *self.get_mut() = value; previous/' \
                    "$dir/base/src/l1_map/entry.rs"
                sed -i 's/value: V) -> Option<V> {/value: V) -> Option<V> where V: Copy {/' "$dir/base/src/l1_map/mod.rs"
            fi
        fi
    fi
    (cd "$dir" && rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu \
        -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=256 -Csymbol-mangling-version=v0 \
        -Csave-temps -Clto=thin -Clink-arg=-Wl,--unresolved-symbols=ignore-all \
        --crate-name=probe --cfg "$mode" main.rs)
done
