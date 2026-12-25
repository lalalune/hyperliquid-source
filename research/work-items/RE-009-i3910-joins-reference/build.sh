#!/usr/bin/env bash
# Rust 1.95.0, x86_64-unknown-linux-gnu. Nothing linked here is executed.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(realpath -m "$1")
mkdir -p "$work"
cp -R "$here/probe/." "$work/"
cd "$work"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$work/deps/target"
export RUSTUP_TOOLCHAIN=1.95.0 RAYON_NUM_THREADS=1
rustc +1.95.0 -vV
cargo +1.95.0 -V
cargo +1.95.0 build --release --locked --offline --manifest-path deps/Cargo.toml -j1
deps="$CARGO_TARGET_DIR/release/deps"
tokio=("$deps"/libtokio-*.rlib)
anyhow=("$deps"/libanyhow-*.rlib)
jem=("$deps"/libtikv_jemallocator-*.rlib)
for file in "$deps"/lib{tokio,anyhow,tikv_jemallocator}-*.rlib; do basename "$file"; done
[[ ${#tokio[@]} == 1 && ${#anyhow[@]} == 1 && ${#jem[@]} == 1 ]]
build() {
    local dir=$1 units=$2
    shift 2
    mkdir "$dir"
    (
        cd "$dir"
        rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes \
            --crate-type=rlib --crate-name=external ../external.rs
        rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes \
            -L "dependency=$deps" --extern "tokio=${tokio[0]}" \
            --extern "tikv_jemallocator=${jem[0]}" --extern "anyhow=${anyhow[0]}" \
            --remap-path-prefix=../= -Ccodegen-units="$units" --extern external=libexternal.rlib \
            -Clto=thin -Csave-temps -Clink-arg=-Wl,--threads=1 -Clink-arg=-Wl,--emit-relocs \
            "$@" ../probe.rs
        sha256sum probe
    )
}
build link 7
build private_io 8 --cfg private_io
build short_poll 7 --cfg short_poll
