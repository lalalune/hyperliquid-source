#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
items=research/work-items
for mode in a b control; do
    for row in tagged-tree twap-build unwind-pair set nested; do
        out="$1/$mode/$row"
        mkdir -p "$out"
        packet=$items/RE-001-foundation-$row
        units=3
        key=u64
        value=Value
        if [[ $row == set ]]; then key='[u8;32]'; fi
        if [[ $row == unwind-pair ]]; then
            units=5
            value=Record
        fi
        if [[ $mode == control ]]; then units=4; fi
        if [[ $row == nested ]]; then units=3; value=E104; fi
        sed "s@L1_MAP@$PWD/src/node115-base/src/l1_map.rs@;s@= KEY;@= $key;@;s@= VAL;@= $value;@" \
            "$items/RE-002-node115-alloc-ring-row-units/probe.rs" >"$out/p.rs"
        case $row in
            nested)
                sed -n '/^pub struct Inner104 /p; /^pub struct E104 /p' \
                    "$items/RE-010-i3919-exchange-begin-block-drops-wave2/probe/exch/src/lib.rs" >>"$out/p.rs"
                if [[ $mode != control ]]; then
                    sed -i '/b(record as/i\    b(std::ptr::drop_in_place::<Vec<(u64,E104)>> as unsafe fn(*mut _));' "$out/p.rs"
                fi ;;
            tagged-tree) cat "$packet/value.rs" >>"$out/p.rs" ;;
            twap-build) sed -n '/^#\[repr(C)\]/,/^fn main()/{ /^fn main()/!p; }' \
                "$items/RE-001-foundation-insert-2dc6610/main.rs" >>"$out/p.rs" ;;
            unwind-pair|set) cat "$items/RE-001-foundation-unwind-pair/types.rs" >>"$out/p.rs" ;;
        esac
        taskset -c 0-4 rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes \
            -Csymbol-mangling-version=v0 -Awarnings -Clto=thin --crate-name=p --emit=obj \
            --remap-path-prefix="$PWD"=. --target=x86_64-unknown-linux-gnu -Ccodegen-units="$units" --out-dir "$out" "$out/p.rs"
    done
done
# The two-crate probe also emits the cleanup called by the tagged loader.
p=research/work-items/RE-001-foundation-tagged-tree
items=research/work-items
args=(taskset -c 0-4 rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0)
for mode in a b control; do
    out="$1/$mode/cleanup"
    mkdir -p "$out"
    cp "$p/"{app,share,rows}.rs "$out/"
    cp "$items/RE-001-foundation-map-promotion/jem.rs" "$out/"
    cp "$p/value.rs" "$out/types.rs"
    sed -n '/^pub struct Inner104 /p; /^pub struct E104 /p' \
        "$items/RE-010-i3919-exchange-begin-block-drops-wave2/probe/exch/src/lib.rs" >>"$out/types.rs"
    if [[ $mode == control ]]; then
        sed -i 's/One, Two/One, Two, Three/' "$out/types.rs"
    fi
    "${args[@]}" -Cembed-bitcode=yes --crate-type=rlib "$out/share.rs" -o "$out/libshare.rlib"
    "${args[@]}" --extern share="$out/libshare.rlib" --crate-name=p --crate-type=cdylib \
        -Clto=thin -Clinker=true --emit=obj --out-dir "$out" -Ccodegen-units=7 \
        --cfg roots -Cllvm-args=-inline-threshold=225 "$out/app.rs"
done
