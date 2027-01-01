#!/bin/bash
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 <arg1> <arg2>" >&2
    exit 2
fi
packet=$(dirname "$0")
for side in a b; do
    dir="$2/$side"
    lib="$1/$side/release/deps"
    mkdir -p "$dir"
    allocator=("$lib"/libtikv_jemallocator-*.rlib)
    test "${#allocator[@]}" = 1
    flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=2 -Cembed-bitcode=yes -L dependency="$lib")
    for variant in probe control; do
        cp "$packet/message.rs" "$dir/lib.rs"
        if test "$variant" = control; then
            sed -i 's/fallback(payload)/fallback(\&payload)/;s/_payload: Payload/_payload: \&Payload/' "$dir/lib.rs"
        fi
        rustc +1.95.0 --crate-name payload --crate-type=rlib "${flags[@]}" "$dir/lib.rs" -o "$dir/libpayload.rlib"
        rustc +1.95.0 --crate-name driver "${flags[@]}" -Clto=thin -Clink-arg=-Wl,--emit-relocs \
            --extern tikv_jemallocator="${allocator[0]}" --extern payload="$dir/libpayload.rlib" \
            "$packet/main.rs" -o "$dir/$variant"
    done
done
