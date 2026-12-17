#!/bin/bash
# Run from the checkout. Supply a fresh output directory for each build.
set -euo pipefail
base=$PWD
out=$(realpath -m "$1")
packet=$(realpath "$(dirname "$0")")
mkdir -p "$out/src" "$out/research/work-items"
for dir in src/*; do
    if [[ -d "$dir" && "$dir" != src/net-utils ]]; then
        ln -s "$base/$dir" "$out/$dir"
    fi
done
mkdir "$out/src/net-utils"
cp -r src/net-utils/{Cargo.toml,Cargo.lock,src} "$out/src/net-utils/"
cp -r research/work-items/RE-012-node115-tcp-reports "$out/research/work-items/"
mkdir "$out/research/work-items/probe"
cp "$packet"/Cargo.{toml,lock} "$out/research/work-items/probe/"
(
    cd "$out"
    git apply --check "$packet/traffic.patch"
    git apply "$packet/traffic.patch"
    RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build -j 2 \
        --manifest-path research/work-items/probe/Cargo.toml --offline --locked --release
)
