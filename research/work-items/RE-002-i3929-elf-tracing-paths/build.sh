#!/usr/bin/env bash
set -eu
src=research/work-items/RE-002-i3929-p01-hyper-fork-client/harness
out="$PWD/work/$1"
mkdir "$out"
cp -r "$src"/{Cargo.toml,Cargo.lock,src,hyper-fork.patch} "$out/"
cd "$out"
cp -r "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-0.14.16 hyper-fork
cp -r "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-tls-0.5.0 hyper-tls-fork
chmod -R u+w hyper-fork
(cd hyper-fork && patch -p1 --fuzz=0 <../hyper-fork.patch)
CARGO_PROFILE_RELEASE_LTO=off cargo +1.95.0 rustc --offline --locked --release -j4 \
    -p hyper --lib -- --remap-path-prefix="$PWD/hyper-fork=z_forks/hyper-fork" \
    --remap-path-prefix=hyper-fork=z_forks/hyper-fork -Ccodegen-units=1 --emit=obj
