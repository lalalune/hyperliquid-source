#!/usr/bin/env bash
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
source_dir="$packet/../RE-010-node115-batch-and-link-handlers"
base="$PWD/work/l1-direct-link"
mkdir -p "$base"
export CARGO_TARGET_DIR="$base/deps"
(cd "$packet/../RE-010-node115-end-block-caller/harness" &&
    cargo +1.95.0 build -j 4 --offline --locked --release -p probe)
deps="$base/deps/release/deps"
libs=("$deps"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1
for pass in first second original; do
    dir="$base/$pass"
    mkdir -p "$dir"
    cd "$dir"
    cp "$source_dir"/{linked,types}.rs .
    sha256sum -c <<'SUM'
cfa04c2e3eb9fececf6d28fd6301ab2fcb51a44a122fb93c8c178dcda33c3ccf  linked.rs
1a791047d76586a9fb2c1397f320dfa733aa12c8518a1ef52bd65081a49e92e5  types.rs
SUM
    if [[ "$pass" != original ]]; then
        patch -p0 <"$packet/linked.patch"
    fi
    rustc +1.95.0 --crate-type bin --edition 2021 --emit=obj -Copt-level=3 \
        -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin -Csave-temps --crate-name probe \
        --cfg direct -Awarnings -L dependency="$deps" --extern "tikv_jemallocator=${libs[0]}" linked.rs
done
