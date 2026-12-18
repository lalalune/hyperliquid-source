#!/usr/bin/env bash
# Build only. No invocation of the linked executables.
set -euo pipefail
packet=$(dirname "$0")
base=research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes
out=work/re001-subscriber-retain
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
echo '078e5d6b1a638c2642d48f4c360d5cdb114a634bb6e99f8783a0caa649743fdf  src/node115-base/src/l1_map.rs' | sha256sum --quiet -c -
for mode in first repeat scalar wide; do
    d=$out/$mode
    mkdir -p "$d"
    cp "$packet/main.rs" "$d/"
    cat src/node115-base/src/l1_map.rs "$packet/retain.rs" > "$d/l1_map.rs"
    flags=(-Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ldependency="$deps" --out-dir="$d")
    rustc +1.95.0 --edition=2021 "${flags[@]}" -Ccodegen-units=1 --crate-type=rlib \
        --extern=tokio="$(rlib tokio)" "$sender/up.rs"
    cfg=()
    if [[ $mode == scalar || $mode == wide ]]; then cfg=(--cfg "$mode"); fi
    rustc +1.95.0 --edition=2024 "${flags[@]}" "${cfg[@]}" -Ccodegen-units=16 \
        -Cllvm-args=-inline-threshold=225 --extern=up="$d/libup.rlib" \
        --extern=tikv_jemallocator="$(rlib tikv_jemallocator)" \
        -C link-arg=-Wl,--emit-relocs "$d/main.rs"
done
