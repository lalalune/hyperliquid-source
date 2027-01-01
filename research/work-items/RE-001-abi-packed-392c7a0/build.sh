#!/bin/bash
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 SRC OUT" >&2
    exit 2
fi
for side in a b; do
    dir="$2/$side"
    mkdir -p "$dir"
    cp "$1/probe/src/"*.rs "$dir/"
    sed -i '/^decoders! {/a\
    0 d_string0: (Text,) => <(Text,) as SolType>::RustType;\
    0 d_string1: (Text,Text) => <(Text,Text) as SolType>::RustType;\
    0 d_string2: (Uint<64>,Text,Uint<64>) => <(Uint<64>,Text,Uint<64>) as SolType>::RustType;\
    9 d_38d3490: (A, Text) => (Address, String);' "$dir/core_writer.rs"
    echo 'use alloy_sol_types::sol_data::String as Text;' >> "$dir/core_writer.rs"
    lib="$1/$side/release/deps"
    args=()
    for dep in node_base tikv_jemallocator alloy_sol_types alloy_primitives; do
        libs=("$lib/lib$dep"-*.rlib)
        test "${#libs[@]}" -eq 1
        args+=(--extern "$dep=${libs[0]}")
    done
    for units in 3 2; do
        rustc +1.95.0 --crate-name core_writer_decoders --edition=2021 \
            -Copt-level=3 -Clto=thin -Ccodegen-units="$units" -Coverflow-checks=yes \
            -Clink-arg=-Wl,--emit-relocs -L dependency="$lib" "${args[@]}" \
            "$dir/main.rs" -o "$dir/probe$units"
    done
done
