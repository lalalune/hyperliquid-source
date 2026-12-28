#!/usr/bin/env bash
# Run from the repository root. Only compile the Rust reconstruction.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
base=research/work-items/RE-008-node115-consensus-identity-batch-17/source/messages.rs
manifest=research/work-items/RE-008-node115-consensus-links-drop-bytes
cache="$PWD/work/link-deps"
rustc +1.95.0 -vV
sha256sum "$base" "$manifest/Cargo.lock"
cargo +1.95.0 build --release --locked --offline -j4 --target-dir "$cache" \
    --manifest-path "$manifest/Cargo.toml"
deps="$cache/release/deps"
tokio=("$deps"/libtokio-*.rlib)
alloc=("$deps"/libtikv_jemallocator-*.rlib)
test "${#tokio[@]}" = 1 && test -f "$tokio" || exit 1
test "${#alloc[@]}" = 1 && test -f "$alloc" || exit 1
tmp=$(mktemp -d "$PWD/work/row-drop.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
common=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin
        -Cllvm-args=-threads=4 -Ldependency="$deps" --extern="tokio=$tokio")
for build in first second; do
    out="$tmp/$build"
    mkdir "$out"
    "${common[@]}" -Ccodegen-units=2 --crate-type=rlib --crate-name=messages --out-dir="$out" "$base"
    "${common[@]}" -Ccodegen-units=1 --emit=obj -Csave-temps --crate-type=cdylib \
        --extern="tikv_jemallocator=$alloc" --crate-name=probe --extern="messages=$out/libmessages.rlib" \
        --out-dir="$out" "$packet/row.rs"
done
python3 -B "$packet/verify.py" "$tmp" "$@"
