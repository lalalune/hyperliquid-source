#!/usr/bin/env bash
set -eu
m=research/work-items/RE-002-i3929-h2-tracing-log-census/harness/Cargo.toml
out="work/$1"
for pkg in hyper tikv-jemallocator; do
    cargo +1.95.0 rustc --locked --offline --release -j4 --manifest-path "$m" \
        --target-dir "$out" -p "$pkg" --lib -- -Cembed-bitcode=yes
done
args=()
for name in hyper tokio tikv_jemallocator; do
    lib=("$out/release/deps/lib$name"-*.rlib)
    [[ ${#lib[@]} == 1 ]]
    args+=(--extern "$name=${lib[0]}")
done
rustc +1.95.0 --edition 2021 -Clto=thin -Csave-temps -O -Coverflow-checks=yes \
    -L dependency="$out/release/deps" "${args[@]}" "$(dirname "$0")/upgrade.rs" -o "$out/test"
