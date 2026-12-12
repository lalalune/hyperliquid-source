#!/bin/bash
set -eu
p="$(cd "$(dirname "$0")" && pwd)"
: "${CARGO_TARGET_DIR:?set CARGO_TARGET_DIR to the tracing subscriber probe output}"
dest="${1:?choose an empty event output directory}"
release="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release"
mkdir -p "$dest"
lib=("$release"/deps/libtracing_core-*.rlib)
alloc=("$release"/deps/libtikv_jemallocator-*.rlib)
native=("$release"/build/tikv-jemalloc-sys-*/out/lib)
[[ ${#lib[@]} == 1 && ${#alloc[@]} == 1 && ${#native[@]} == 1 ]]
rustc +1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu --crate-name eventprobe \
    -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps \
    -Ldependency="$release/deps" -Lnative="${native[0]}" \
    --extern tracing_core="${lib[0]}" --extern tikv_jemallocator="${alloc[0]}" \
    --out-dir "$dest" "$p/event.rs"
