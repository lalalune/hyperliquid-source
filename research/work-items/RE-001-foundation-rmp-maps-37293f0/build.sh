#!/bin/bash
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != --reuse ]; }; then
    echo "usage: $0 <arg1> [--reuse]" >&2
    exit 2
fi
p=$(dirname "$0")
stream=research/work-items/RE-001-node115-foundation-stream-rows
export LEVEL_PACKET="$PWD/research/work-items/RE-001-node115-foundation-spot-level-map"
base=$1
if [ "${2:-}" != --reuse ]; then
    bash "$stream/build.sh" "$base"
fi
dep=$base/x86_64-unknown-linux-gnu/release/deps
flags=(--edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=y
       -Csymbol-mangling-version=v0 -Ldependency="$dep" -Ldependency="$base/release/deps")
for lib in serde serde_json tikv_jemallocator alt_state_decode rmp_serde; do
    r=("$dep"/lib"$lib"-*.rlib)
    test "${#r[@]}" = 1 && test -f "${r[0]}"
    flags+=(--extern "$lib=${r[0]}")
done
# Retain the stream Rows visitor and its MessagePack reader.
sed -e '1,4c use alt_state_decode::L1Map;' -e '/^type Json/,$d' "$stream/src/main.rs" >"$base/maps.rs"
cat "$p/main.rs" >>"$base/maps.rs"
for mode in model control; do
    out="$base/$mode"
    mkdir -p "$out"
    extra=()
    if [ "$mode" = control ]; then extra=(--cfg no_append); fi
    rustc +1.95.0 "${flags[@]}" --crate-type=rlib "${extra[@]}" --out-dir "$out" "$p/rows.rs"
    rustc +1.95.0 "${flags[@]}" --extern rows="$out/librows.rlib" -Clto=thin -Ccodegen-units=16 \
        -Cllvm-args=-threads=1 --emit=obj --out-dir "$out" "$base/maps.rs"
done
