#!/bin/bash
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != --reuse ]; }; then
    echo "usage: $0 <arg1> [--reuse]" >&2
    exit 2
fi
p=$(dirname "$0")
stream=research/work-items/RE-001-node115-foundation-stream-rows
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
cat "$p/main.rs" >"$base/dmaps.rs"
for width in 20 19 21 25; do
    out="$base/control$width"
    if [[ $width == 20 ]]; then out="$base/mfinal"; fi
    mkdir -p "$out"
    sed "s/u8; 20/u8; $width/g" "$p/rows.rs" > "$out/rows.rs"
    rustc +1.95.0 "${flags[@]}" --crate-type=rlib --out-dir "$out" "$out/rows.rs"
    rustc +1.95.0 "${flags[@]}" --extern rows="$out/librows.rlib" -Clto=thin -Ccodegen-units=6 \
        -Cllvm-args=-threads=1 --emit=obj --out-dir "$out" "$base/dmaps.rs"
done
