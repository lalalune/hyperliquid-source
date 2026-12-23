#!/usr/bin/env bash
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: build.sh OUTDIR}
mkdir -p "$out"
out=$(cd "$out" && pwd)
CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --manifest-path src/node115-base/Cargo.toml \
    --features tokio-supervision --locked --offline --release -j"${CARGO_BUILD_JOBS:-4}" --target-dir "$out/base"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 RUSTFLAGS="-C link-arg=-Wl,--emit-relocs" \
    cargo +1.95.0 build --offline --locked --release -j"${CARGO_BUILD_JOBS:-4}" \
    --manifest-path research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes/Cargo.toml \
    --target-dir "$out/dependencies"
deps=$out/base/release/deps
lib=$out/dependencies/release/deps
rlib() {
    set -- "$1"/lib"$2"-*.rlib
    test "$#" = 1 && test -f "$1"
    printf '%s' "$1"
}
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=off -Clto=thin
       -Ldependency="$deps" -Ldependency="$lib"
       --extern=node115_base="$(rlib "$deps" node115_base)"
       --extern=rustc_hash="$(rlib "$deps" rustc_hash)")
for mode in first; do
    d=$out/$mode
    mkdir -p "$d"
    cp "$packet"/{main,up}.rs "$d/"
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=1 --crate-type=rlib \
        --extern=parking_lot="$(rlib "$deps" parking_lot)" "$d/up.rs" --out-dir="$d"
    rustc +1.95.0 "${flags[@]}" --extern=up="$d/libup.rlib" \
        --extern=tikv_jemallocator="$(rlib "$lib" tikv_jemallocator)" \
        -C link-arg=-Wl,--emit-relocs -Ccodegen-units=4 -Csave-temps "$d/main.rs" --out-dir="$d"
done
