#!/usr/bin/env bash
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
parent="$packet/../RE-010-node115-order-batch-and-validator-vote"
base="$PWD/work/l1-votes"
export CARGO_TARGET_DIR="$base/deps"
(cd "$packet/../RE-010-node115-end-block-caller/harness" &&
    cargo +1.95.0 build -j 4 --offline --locked --release -p probe)
deps="$base/deps/release/deps"
libs=("$deps"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1
for build in first second; do
    for router in direct timed recording; do
        dir="$base/$build/$router"
        mkdir -p "$dir"
        cd "$dir"
        cp "$parent"/{vote,types}.rs .
        sha256sum -c <<'SUM'
98e98dbd414d93877ed6a25fa09615f7cbb0e53f248cc73d044168f9e38353a3  vote.rs
ef9bf50988afc23f99359a92e92728452db5d25418e669b50b4bc245421304cd  types.rs
SUM
        patch -p0 <"$packet/vote.patch"
        rustc +1.95.0 --crate-type bin --edition 2021 --emit=obj -Copt-level=3 \
            -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin -Csave-temps --crate-name probe \
            --cfg "$router" -Awarnings -L dependency="$deps" --extern "tikv_jemallocator=${libs[0]}" vote.rs
    done
done
