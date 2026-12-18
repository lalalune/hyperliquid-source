#!/usr/bin/env bash
set -euo pipefail
packet=$(dirname "$0")
base=research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes
messages=research/work-items/RE-008-node115-consensus-identity-batch-17/source/messages.rs
echo "0281f7c60b62c90881c9d819daa86458faee570c66b83bf40c1cdafa113051b6  $messages" | sha256sum -c --quiet
vendor=src/net-utils/vendor/tokio-1.53.1/src
tree=$(cd "$vendor" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum)
test "${tree%% *}" = 07240eba555f1e42fa97da546836b9f561446b03d8bc29f7ee5463bf945ee9a5
out=work/re001-out-receiver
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
for mode in first repeat; do
    d=$out/$mode
    mkdir -p "$d"
    cp "$packet/main.rs" "$d/"
    cp "$messages" "$d/up.rs"
    flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ldependency="$deps" --out-dir="$d")
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=1 --crate-type=rlib --crate-name=tokio \
        --cfg 'feature="sync"' --cfg 'feature="parking_lot"' --cfg 'feature="rt"' \
        --extern=parking_lot="$(rlib parking_lot)" --extern=pin_project_lite="$(rlib pin_project_lite)" \
        --cap-lints=allow "$vendor/lib.rs"
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=2 --extern=tokio="$d/libtokio.rlib" --crate-type=rlib "$d/up.rs"
    link=(-Ccodegen-units=2 -Cllvm-args=-rotation-max-header-size=4 -Cllvm-args=-inline-cold-callsite-threshold=75
          -Cllvm-args=-inline-threshold=225 -Ldependency="$d" --extern=up="$d/libup.rlib" --extern=tokio="$d/libtokio.rlib"
          --extern=tikv_jemallocator="$(rlib tikv_jemallocator)" -C link-arg=-Wl,--emit-relocs)
    rustc +1.95.0 "${flags[@]}" "${link[@]}" -Cllvm-args=-force-import-all "$d/main.rs" 2>"$d/diagnostics.log"
done
rustc +1.95.0 "${flags[@]}" "${link[@]}" "$d/main.rs" -o "$out/plain"
