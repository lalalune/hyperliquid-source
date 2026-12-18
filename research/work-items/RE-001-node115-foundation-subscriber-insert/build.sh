#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
base=research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes
(cd "$base" && sha256sum --quiet -c MANIFEST.sha256)
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 RUSTFLAGS="-C link-arg=-Wl,--emit-relocs" \
    cargo +1.95.0 build --offline --locked --release -j3 --manifest-path "$base/Cargo.toml" \
        --target-dir work/re001-chan-drain/dependencies
deps=work/re001-chan-drain/dependencies/release/deps
rlib() {
    set -- "$deps"/lib"$1"-*.rlib
    test "$#" = 1 && test -f "$1"
    printf '%s' "$1"
}
sender=research/work-items/RE-001-node115-foundation-subscriber-drops
(cd "$sender" && sha256sum --quiet -c MANIFEST.sha256)
base=research/work-items/RE-001
for mode in first repeat control; do
    d=work/re001-subscriber-insert/$mode
    mkdir -p "$d/base/src/l1_map"
    cp "$p/"{main,rows}.rs "$d"
    cp "$base-node115-foundation-l1map-insert-calls/src/l1_map/"{entry,mod}.rs "$d/base/src/l1_map/"
    (cd "$d" && python3 -) < "$base-foundation-insert-2dc2a60/borrow.py"
    sed -i 's/pub fn insert(\&mut self/#[inline(always)] pub fn insert(\&mut self/' "$d/base/src/l1_map/entry.rs"
    if [[ $mode == control ]]; then
        sed -i 's/fn add(self,/#[inline(always)] fn add(self,/' "$d/base/src/l1_map/entry.rs"
    fi
    flags=(--edition=2021 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ldependency="$deps" --out-dir="$d" --remap-path-prefix="$d=")
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=1 --crate-type=rlib --extern=tokio="$(rlib tokio)" "$sender/up.rs"
    flags+=(-Ccodegen-units=16 --extern=up="$d/libup.rlib" -Ldependency="$d")
    rustc +1.95.0 "${flags[@]}" --crate-type=rlib "$d/rows.rs"
    rustc +1.95.0 "${flags[@]}" --extern=rows="$d/librows.rlib" --extern=tikv_jemallocator="$(rlib tikv_jemallocator)" -Clink-arg=-Wl,--emit-relocs "$d/main.rs"
done
