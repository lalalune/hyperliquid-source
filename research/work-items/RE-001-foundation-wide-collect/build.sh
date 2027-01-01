#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
root=$1
template=research/work-items/RE-002-node115-alloc-ring-row-units/probe.rs
types=research/work-items/RE-001-foundation-wide-promotion/types.rs
exch=research/work-items/RE-010-i3919-exchange-begin-block-drops-wave2/probe/exch/src/lib.rs

probe() {
    out="$root/$mode/$1"
    mkdir -p "$out"
    sed "s@L1_MAP@$PWD/src/node115-base/src/l1_map.rs@;s@= KEY;@= u64;@;s@= VAL;@= $2;@" "$template" >"$out/p.rs"
    case "$1" in
        Value) cat "$types" >>"$out/p.rs"
            sed -i '/b(other_tree as/d' "$out/p.rs" ;;
        Annotation|Elements) cat "$types" >>"$out/p.rs"
            sed -i '/b(other_tree as/d; /b(other_words as/d' "$out/p.rs"
            if [ "$1" = Elements ]; then sed -i '/b(demote as/d' "$out/p.rs"; fi ;;
        E104) sed -n '/^pub struct Inner104 /p; /^pub struct E104 /p' "$exch" >>"$out/p.rs"
            sed -i '/b(record as/d; /b(other_tree as/d; /b(other_words as/d' "$out/p.rs" ;;
    esac
    taskset -c 0-4 rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes \
        -Awarnings -Csymbol-mangling-version=v0 -Clto=thin --crate-name=p --emit=obj \
        --remap-path-prefix="$PWD"=. --target=x86_64-unknown-linux-gnu -Ccodegen-units="$3" --out-dir "$out" "$out/p.rs"
}

for mode in a b; do
    probe 112 '(String,String,[u64;7])' 3
    probe 120 '(String,String,[u64;8])' 3
    probe 224 '(String,String,[u64;21])' 3
    probe Value Value 4
    probe Annotation Annotation 5
    probe Elements Annotation 4
    probe E104 E104 5
done
