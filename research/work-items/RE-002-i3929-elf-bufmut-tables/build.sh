#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
d=$1
h=research/work-items/RE-011-i3922-jsonrpsee-server-glue/harness
p=research/work-items/RE-002-node115-bytes-bufmut-link
echo "dd2f824b66e3fa09c3504c49713c6dcd57c04f821e0d664198b6a3d5a5d8a94f  $h/Cargo.lock" | sha256sum -c -
echo "6529a8ad5dac5d2133e76f758332bab9db15fb208a5e681214f2d9b1c02e5a48  $p/writer.rs" | sha256sum -c -
CFLAGS=-g0 cargo +1.95.0 build --locked --offline -j4 --release --lib \
  --manifest-path "$h/Cargo.toml" --target-dir "$d"
deps="$d/release/deps"
bytes=("$deps"/libbytes-*.rlib)
jem=("$deps"/libtikv_jemallocator-*.rlib)
test "${#bytes[@]}" = 1 && test "${#jem[@]}" = 1 || exit 1
for mode in mixed1 mixed2 mixed3 single1; do
    out="$d/$mode"
    mkdir -p "$out"
    flags=(+1.95.0 --edition=2021 -Clto=thin -Csave-temps -Coverflow-checks=yes
           -Copt-level=3 -L "dependency=$deps" --cfg "${mode%?}")
    rustc "${flags[@]}" --extern "bytes=$bytes" --crate-name dynbuf --crate-type rlib \
        -Clinker-plugin-lto -Ccodegen-units="${mode: -1}" "$p/writer.rs" -o "$out/libdynbuf.rlib"
    rustc "${flags[@]}" --extern "tikv_jemallocator=$jem" --extern "dynbuf=$out/libdynbuf.rlib" \
        "$here/main.rs" -o "$out/probe"
done
args=()
for name in alloy_consensus alloy_eips tikv_jemallocator; do
    files=("$deps/lib$name"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$name=${files[0]}")
done
for mode in hashes extra; do
    mkdir -p "$d/$mode"
    rustc +1.95.0 --edition=2021 -Clto=thin -Csave-temps -Coverflow-checks=yes -Copt-level=3 \
        -L "dependency=$deps" "${args[@]}" --cfg "$mode" "$here/envelope.rs" -o "$d/$mode/probe"
done
