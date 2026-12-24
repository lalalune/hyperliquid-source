#!/bin/bash
# Negative controls: rebuild the harness with another type for the version field and print the size of
# deserialize_option::<OptionVisitor<T>> for that T (node #115: 427 bytes).
# Usage: controls.sh SCRATCH_DIRECTORY. Nothing is executed apart from the compiler.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: controls.sh SCRATCH_DIRECTORY}")
variant() {
    name=$1; ty=$2
    rm -rf "$out/$name"; mkdir -p "$out/$name"; cp -r "$packet/harness" "$out/$name/harness"
    sed -i "s/pub version: Option<VisorHash>/pub version: Option<$ty>/" "$out/$name/harness/l/src/small.rs"
    (cd "$out/$name/harness" && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/$name/target" \
        RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --release --offline --locked --quiet)
    for o in "$out/$name"/target/release/deps/alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o; do
        nm -S --defined-only "$o"
    done | grep "ReadRefReaderShEE.*18deserialize_option.*OptionVisitor.*_16alt_state_decode[0-9a-z]*${ty}E" | while read -r _ s _; do echo "$name Option<$ty>: $((16#$s)) bytes"; done
    rm -rf "$out/$name"
}
variant as_is VisorHash
variant direct_h160 H160
variant derived_newtype Address
