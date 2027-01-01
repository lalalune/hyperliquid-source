#!/bin/bash
# Compile against the locked state-decoder build in the spot probe.
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 <arg1> <arg2>" >&2
    exit 2
fi
p=research/work-items/RE-001-foundation-map-seq-281aa80
base=$1
n=$2
deps=$base/spot$n/x86_64-unknown-linux-gnu/release/deps
flags=()
for crate in alt_state_decode small_map rmp_serde tikv_jemallocator; do
    libs=("$deps"/lib"$crate"-*.rlib)
    test "${#libs[@]}" = 1 && test -f "${libs[0]}" || exit 1
    flags+=(--extern "$crate=${libs[0]}")
done
for units in 3 5 3-map 5-rows; do
    extra=()
    if [ "$units" = 3 ] || [ "$units" = 5-rows ]; then extra=(--cfg with_rows); fi
    out="$base/annotation$n-$units"
    mkdir -p "$out"
    rustc +1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu \
        -C opt-level=3 -C overflow-checks=y -C lto=thin -C codegen-units="${units%%-*}" \
        --emit=obj -C symbol-mangling-version=v0 -C llvm-args=-threads=1 \
        -L "dependency=$deps" -L "dependency=$base/spot$n/release/deps" \
        "${flags[@]}" "${extra[@]}" --out-dir "$out" "$p/annotation.rs"
done
