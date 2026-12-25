#!/usr/bin/env bash
# build.sh OUT {vend|fork} UNITS [H2_UNITS]: build one probe with ThinLTO and leave its objects in OUT/objects
# UNITS is the codegen-unit count of the probe crate, H2_UNITS that of the h2 crate (default: cargo's 16).
set -eu
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; out=$(cd "$1" && pwd)
rm -rf "$out/src" "$out/objects"; cp -r "$here/$2" "$out/src"; cd "$out/src"
if [ "$2" = fork ]; then
    reg=$(dirname "$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-0.14.16 | head -1)")
    cp -r "$reg/hyper-0.14.16" hyper-fork; cp -r "$reg/hyper-tls-0.5.0" hyper-tls-fork
    chmod -R u+w hyper-fork hyper-tls-fork
    rm -f hyper-fork/Cargo.lock hyper-fork/.cargo-ok hyper-tls-fork/Cargo.lock hyper-tls-fork/.cargo-ok
    (cd hyper-fork && patch -s -p1 < ../hyper-fork.patch)
fi
cfg=(); if [ $# = 4 ]; then cfg=(--config "profile.release.package.h2.codegen-units=$4"); fi
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/target" RUSTFLAGS="-C save-temps --cap-lints allow" \
    cargo +1.95.0 rustc --release --offline --locked -j4 "${cfg[@]}" --bins -- -Ccodegen-units="$3"
mkdir "$out/objects"; mv "$out"/target/release/deps/*.rcgu.o "$out/objects/"
rm -rf "$out/target"
