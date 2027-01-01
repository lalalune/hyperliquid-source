#!/bin/bash
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 SRC OUT" >&2
    exit 2
fi
packet=$(dirname "$0")
for side in a b; do
    dir="$2/$side"
    mkdir -p "$dir"
    cp "$1/probe/src/"*.rs "$dir/"
    sed -i '/^mod /d;s/weights::run/core_writer::weights::run/' "$dir/main.rs"
    sed -i '/^decoders! {/a\
    0 d_string0: (Text,) => <(Text,) as SolType>::RustType;\
    0 d_string1: (Uint<64>,Text,Uint<64>) => <(Uint<64>,Text,Uint<64>) as SolType>::RustType;\
    0 d_string2: (Text,Uint<64>) => <(Text,Uint<64>) as SolType>::RustType;\
    0 d_string3: (Uint<64>,Text,Text) => <(Uint<64>,Text,Text) as SolType>::RustType;\
    0 d_string4: (Text,Text,Text) => <(Text,Text,Text) as SolType>::RustType;
    /keep(d_38d3880(input));/i\            keep(d_38d3490(input));
    ' "$dir/core_writer.rs"
    cat "$packet/error.rs" >> "$dir/core_writer.rs"
    echo 'pub mod weights;' >> "$dir/core_writer.rs"
    # Keep the validation set, retaining error constructors only for the first four pairs.
    sed -i '/keep(Error::type_check_fail_token/,/as Fail/d
    /pub fn run() {/a\
    keep(Vec::<u64>::reserve as fn(\&mut Vec<u64>,usize));\
    macro_rules! failures {\
        ($($b:literal $c:literal),*) => {$(\
            keep(Error::type_check_fail_token::<(Uint<16>, Uint<$b>, Uint<$c>, Uint<120>)>\
                as Fail<(Uint<16>, Uint<$b>, Uint<$c>, Uint<120>)>);\
        )*};\
    }\
    failures!(24 80,24 88,24 96,24 104,24 112,40 80,40 88,40 96,40 104,40 112,\
              48 80,48 88,48 96,48 104,48 112,56 80,56 88,56 96,56 104,56 112);
    ' "$dir/weights.rs"
    lib="$1/$side/release/deps"
    args=(-Copt-level=3 -Ccodegen-units=2 -Coverflow-checks=yes -Cembed-bitcode=yes --edition=2021 -L dependency="$lib")
    for dep in node_base tikv_jemallocator alloy_sol_types alloy_primitives const_hex; do
        libs=("$lib/lib$dep"-*.rlib)
        if test "$dep" = const_hex; then libs=("$lib/libconst_hex-f4d311552b1f463d.rlib"); fi
        test "${#libs[@]}" -eq 1
        args+=(--extern "$dep=${libs[0]}")
    done
    for variant in probe control; do
        if test "$variant" = control; then
            sed -i 's/^    #\[cold\]/    #[inline(always)]/' "$dir/core_writer.rs"
        fi
        rustc +1.95.0 --crate-name core_writer --crate-type=rlib "${args[@]}" \
            "$dir/core_writer.rs" -o "$dir/libcore_writer.rlib"
        rustc +1.95.0 --crate-name core_writer_decoders -Clto=thin -Clink-arg=-Wl,--emit-relocs \
            "${args[@]}" --extern core_writer="$dir/libcore_writer.rlib" "$dir/main.rs" -o "$dir/$variant"
    done
done
