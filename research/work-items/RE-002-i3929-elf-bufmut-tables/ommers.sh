#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
d=$1
h=research/work-items/RE-011-i3922-jsonrpsee-server-glue/harness
echo "dd2f824b66e3fa09c3504c49713c6dcd57c04f821e0d664198b6a3d5a5d8a94f  $h/Cargo.lock" | sha256sum -c -
CFLAGS=-g0 cargo +1.95.0 build --locked --offline -j4 --release --lib \
    --features alloy-primitives/asm-keccak --manifest-path "$h/Cargo.toml" --target-dir "$d"
for mode in asm default; do
    deps="$d/release/deps"
    if test "$mode" = default; then deps="$2/release/deps"; fi
    out="$d/$mode"
    mkdir -p "$out"
    args=()
    for name in alloy_consensus tikv_jemallocator; do
        files=("$deps/lib$name"-*.rlib)
        test "${#files[@]}" = 1
        args+=(--extern "$name=${files[0]}")
    done
    flags=(+1.95.0 --edition=2021 -Clto=thin -Csave-temps -Coverflow-checks=yes
           -Copt-level=3 -L "dependency=$deps")
    rustc "${flags[@]}" "${args[@]}" --crate-type rlib -Clinker-plugin-lto -Ccodegen-units=16 \
        "$here/ommers.rs" -o "$out/libommers.rlib"
    rustc "${flags[@]}" --extern "ommers=$out/libommers.rlib" "$here/driver.rs" -o "$out/probe"
done
