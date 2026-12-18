#!/usr/bin/env bash
# Build-only. Neither linked image is executed.
set -euo pipefail
packet=$(dirname "$0")
base=research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes
vendor=src/net-utils/vendor/tokio-1.53.1/src
tree=$(cd "$vendor" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum)
test "${tree%% *}" = 07240eba555f1e42fa97da546836b9f561446b03d8bc29f7ee5463bf945ee9a5
out=work/re001-bounded-drain
(cd "$base" && sha256sum --quiet -c MANIFEST.sha256)
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 RUSTFLAGS="-C link-arg=-Wl,--emit-relocs" \
    cargo +1.95.0 build --offline --locked --release -j3 --manifest-path "$base/Cargo.toml" \
        --target-dir "work/re001-chan-drain/dependencies"
deps=work/re001-chan-drain/dependencies/release/deps
rlib() {
    set -- "$deps"/lib"$1"-*.rlib
    test "$#" = 1 && test -f "$1"
    printf '%s' "$1"
}
for mode in plain first again; do
    d=$out/$mode
    mkdir -p "$d"
    cp -R "$vendor" "$d/"
    cp "$packet"/{main,up}.rs "$d/"
    python3 "$packet/model.py" "$d" "$mode"
    flags=(--remap-path-prefix="$d"=bounded-drain --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ldependency="$deps" --out-dir="$d")
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=1 --crate-type=rlib --crate-name=tokio \
        --cfg 'feature="sync"' --cfg 'feature="parking_lot"' --cfg 'feature="rt"' \
        --extern=parking_lot="$(rlib parking_lot)" --extern=pin_project_lite="$(rlib pin_project_lite)" \
        --cap-lints=allow "$d/src/lib.rs"
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=1 --crate-type=rlib "$d/up.rs"
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=16 -Cllvm-args=-inline-threshold=300 \
        -Cllvm-args=-rotation-max-header-size=16 -Cllvm-args=-inline-cold-callsite-threshold=0 \
        -Cllvm-args=-force-import-all --extern=up="$d/libup.rlib" --extern=tokio="$d/libtokio.rlib" \
        --extern=tikv_jemallocator="$(rlib tikv_jemallocator)" -C link-arg=-Wl,--emit-relocs \
        "$d/main.rs" 2>"$d/diagnostics.log"
done
