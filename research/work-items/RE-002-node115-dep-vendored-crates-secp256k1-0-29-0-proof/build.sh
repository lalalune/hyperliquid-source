#!/bin/bash
set -eu
p=$(dirname "$0")
d=$1
rustc +1.95.0 -V
v=src/node115-consensus/vendor
r=(rustc +1.95.0 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes --out-dir "$d" -L "dependency=$d")
lib() {
    local name=$1 edition=$2 src=$3
    shift 3
    "${r[@]}" --crate-type rlib --crate-name "$name" --edition "$edition" "$src/src/lib.rs" "$@"
}
c=(--cfg 'feature="std"' --cfg 'feature="alloc"' --cfg 'feature="recovery"')
lib secp256k1_sys 2021 "$v/secp256k1-sys-0.10.0" "${c[@]}"
lib secp256k1 2021 "$v/secp256k1-0.29.0" "${c[@]}" --extern secp256k1_sys="$d/libsecp256k1_sys.rlib" --remap-path-prefix="$v=/home/ubuntu/hl/code_Mainnet/z_vendor"
a=$d
lib libc 2021 "$a/libc-0.2.191"
l=(--extern libc="$d/liblibc.rlib")
lib tikv_jemalloc_sys 2018 "$a"/tikv-jemalloc-sys-0.6.1+* "${l[@]}" --cfg prefixed
lib tikv_jemallocator 2018 "$a/tikv-jemallocator-0.6.0" "${l[@]}" --extern tikv_jemalloc_sys="$d/libtikv_jemalloc_sys.rlib"
"${r[@]}" --edition 2021 -Clto=thin -Csave-temps -Clinker=true "$p/probe.rs" --extern secp256k1="$d/libsecp256k1.rlib" --extern tikv_jemallocator="$d/libtikv_jemallocator.rlib"
