#!/bin/bash
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 <arg1> <arg2>" >&2
    exit 2
fi
for side in a b; do
    dir="$2/$side"
    mkdir -p "$dir"
    cp "$1/probe/src/"*.rs "$dir/"
    cat >> "$dir/core_writer.rs" <<'RS'

#[inline(never)]
pub fn decode_word(input: &[u8]) -> Option<alloy_primitives::U256> {
    abi_decode(|| Uint::<256>::abi_decode_validate(input))
}
RS
    sed -i '/keep(decode_u64(input))/a\            keep(decode_word as fn(\&[u8]) -> Option<alloy_primitives::U256>);' "$dir/core_writer.rs"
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
