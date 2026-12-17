#!/usr/bin/env bash
set -eu
m=research/work-items/RE-002-node115-vendor-census/build1/Cargo.toml
j=research/work-items/RE-002-i3929-h2-hyper-vendor-wave2/harness/w_h1429/Cargo.toml
out="work/$1"
export CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
for spec in "axum:$m" "tikv-jemallocator:$j"; do
    if [[ $1 == fetch ]]; then
        cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "${spec#*:}"
    else
        flags=()
        if [[ ${spec%:*} == axum && $# == 2 ]]; then
            flags+=("-Ccodegen-units=$2")
        fi
        cargo +1.95.0 rustc --locked --offline --release -j4 --manifest-path "${spec#*:}" \
            --target-dir "$out" -p "${spec%:*}" --lib -- -Cembed-bitcode=yes "${flags[@]}"
    fi
done
if [[ $1 == fetch ]]; then exit 0; fi
args=()
for name in axum tower tikv_jemallocator; do
    lib=("$out/release/deps/lib$name"-*.rlib)
    [[ ${#lib[@]} == 1 ]]
    args+=(--extern "$name=${lib[0]}")
done
rustc +1.95.0 --edition 2021 -Clto=thin -Csave-temps -O -Coverflow-checks=yes \
    -L dependency="$out/release/deps" "${args[@]}" "$(dirname "$0")/header.rs" -o "$out/test"
