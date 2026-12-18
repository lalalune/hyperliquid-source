#!/usr/bin/env bash
set -euo pipefail
packet=$(dirname "$0")
out=work/re001-out-capture
base=research/work-items/RE-001-node115-foundation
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
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=off -Clto=thin
       -Ldependency="$deps" -Ldependency="$lib"
       --extern=node115_base="$(rlib "$deps" node115_base)"
       --extern=rustc_hash="$(rlib "$deps" rustc_hash)")
for mode in first repeat; do
    d=$out/$mode
    mkdir -p "$d"
    cp "$packet/main.rs" "$base-lock-finalizers/up.rs" "$d/"
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=1 --crate-type=rlib \
        --extern=parking_lot="$(rlib "$deps" parking_lot)" "$d/up.rs" --out-dir="$d"
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=1 --crate-type=rlib --crate-name tx \
        --extern=tokio="$(rlib "$lib" tokio)" "$base-subscriber-drops/up.rs" --out-dir="$d"
    cp "$packet/shared.rs" "$d/"
    cp "$base-dual-observers/main.rs" "$d/observers.rs"
    msg=research/work-items/RE-008-node115-consensus-identity-batch-17/source/messages.rs
    echo "0281f7c60b62c90881c9d819daa86458faee570c66b83bf40c1cdafa113051b6  $msg" | sha256sum -c --quiet
    rustc +1.95.0 "${flags[@]}" --extern=tokio="$(rlib "$lib" tokio)" --crate-type=rlib "$msg" --out-dir="$d"
    deps_flags=(--extern=up="$d/libup.rlib" --extern=tx="$d/libtx.rlib"
        --extern=tikv_jemallocator="$(rlib "$lib" tikv_jemallocator)")
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=1 --crate-type=rlib "${deps_flags[@]}" \
        --extern=tokio="$(rlib "$lib" tokio)" --extern=messages="$d/libmessages.rlib" \
        "$d/shared.rs" --out-dir="$d"
    link=(-Ccodegen-units=16 -Ldependency="$d" --extern=shared="$d/libshared.rlib"
        -Cllvm-args=-inline-cold-callsite-threshold=75 -C link-arg=-Wl,--emit-relocs)
    rustc +1.95.0 "${flags[@]}" "${deps_flags[@]}" "${link[@]}" -Cllvm-args=-force-import-all \
        "$d/main.rs" --out-dir="$d" 2>"$d/diagnostics.log"
done
rustc +1.95.0 "${flags[@]}" "${deps_flags[@]}" "${link[@]}" "$d/main.rs" -o "$out/plain"
