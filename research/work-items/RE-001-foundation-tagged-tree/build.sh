#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=$(dirname "$0")
items=research/work-items
args=(taskset -c 0-4 rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0)
for mode in a b control; do
    out="$1/$mode"
    mkdir -p "$out/ring"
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
        -Clto=thin -Clinker=true -Csave-temps --out-dir "$out" -Ccodegen-units=7 \
        --cfg roots -Cllvm-args=-inline-threshold=225 "$out/app.rs"
    sed "s@L1_MAP@$PWD/src/node115-base/src/l1_map.rs@;s@= KEY;@= u64;@;s@= VAL;@= Value;@" \
        "$items/RE-002-node115-alloc-ring-row-units/probe.rs" >"$out/ring/p.rs"
    cat "$out/types.rs" >>"$out/ring/p.rs"
    "${args[@]}" -Awarnings -Clto=thin --crate-name=p --emit=obj --remap-path-prefix="$PWD"=. --target=x86_64-unknown-linux-gnu \
        -Ccodegen-units=3 --out-dir "$out/ring" "$out/ring/p.rs"
done
