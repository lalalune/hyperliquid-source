#!/usr/bin/env bash
set -euo pipefail
packet=$(dirname "$0")
out=work/re001-header-parent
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
    cp "$packet"/{parent,consume}.rs "$packet/../RE-001-node115-foundation-header-index/main.rs" "$d/"
    args=(--cfg tree)
    if [[ $mode = plain ]]; then args=(); fi
    flags=(--edition=2024 -Copt-level=3 -Ldependency="$deps" -Ldependency="$lib")
    rustc +1.95.0 "${flags[@]}" -Coverflow-checks=off -Ccodegen-units=2 \
        --extern=node115_base="$(rlib "$deps" node115_base)" \
        --extern=tikv_jemallocator="$(rlib "$lib" tikv_jemallocator)" \
        -Cllvm-args=-rotation-max-header-size=4 -Cllvm-args=-inline-cold-callsite-threshold=75 \
        -Cllvm-args=-inline-threshold=225 --crate-type=rlib --crate-name=lib \
        -Adead_code "${args[@]}" "$d/parent.rs" -o "$d/liblib.rlib"
    rustc +1.95.0 "${flags[@]}" -C link-arg=-Wl,--emit-relocs \
        --extern=lib="$d/liblib.rlib" "$d/consume.rs" -o "$d/main"
done
