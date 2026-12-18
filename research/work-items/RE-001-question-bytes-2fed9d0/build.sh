#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
base=$1
if [ "${2:-}" != --reuse ]; then
    bash research/work-items/RE-001-node115-foundation-json-validator-action-rows/build.sh "$base"
fi
dep=$base/x86_64-unknown-linux-gnu/release/deps
flags=(--edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=y
       -Csymbol-mangling-version=v0 -Ldependency="$dep" -Ldependency="$base/release/deps")
for lib in serde serde_json tikv_jemallocator alt_state_decode rmp_serde; do
    r=("$dep"/lib"$lib"-*.rlib)
    test "${#r[@]}" = 1 && test -f "${r[0]}"
    flags+=(--extern "$lib=${r[0]}")
done
for mode in full control; do
    out=$base/question-$mode
    mkdir -p "$out"
    cp "$p/main.rs" "$out/qs.rs"
    if [ "$mode" = control ]; then
        sed -i '/type Live =/d; /black_box(Live::/d' "$out/qs.rs"
    fi
    rustc +1.95.0 "${flags[@]}" --crate-name qs -Clto=thin -Ccodegen-units=16 \
        -Cllvm-args=-threads=1 --emit=obj --out-dir "$out" "$out/qs.rs"
done
