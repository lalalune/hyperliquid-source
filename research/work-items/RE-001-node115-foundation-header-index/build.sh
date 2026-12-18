#!/usr/bin/env bash
set -euo pipefail
packet=$(dirname "$0")
out=work/re001-header-index
CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --manifest-path src/node115-base/Cargo.toml \
    --features tokio-supervision --locked --offline --release -j4 --target-dir "work/re001-lock-finalizers/base"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 RUSTFLAGS="-C link-arg=-Wl,--emit-relocs" \
    cargo +1.95.0 build --offline --locked --release -j4 \
    --manifest-path research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes/Cargo.toml \
    --target-dir work/re001-chan-drain/dependencies
deps=work/re001-lock-finalizers/base/release/deps
lib=work/re001-chan-drain/dependencies/release/deps
rlib() {
    set -- "$1"/lib"$2"-*.rlib
    test "$#" = 1 && test -f "$1"
    printf '%s' "$1"
}
for mode in first repeat plain; do
    d=$out/$mode
    mkdir -p "$d"
    cp "$packet/main.rs" "$d/"
    args=(--cfg iter)
    if [[ $mode = plain ]]; then args=(); fi
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=off -Clto=thin \
        -Ccodegen-units=8 -C link-arg=-Wl,--emit-relocs -Ldependency="$deps" -Ldependency="$lib" \
        --extern=node115_base="$(rlib "$deps" node115_base)" \
        --extern=tikv_jemallocator="$(rlib "$lib" tikv_jemallocator)" \
        "${args[@]}" "$d/main.rs" --out-dir="$d"
done
