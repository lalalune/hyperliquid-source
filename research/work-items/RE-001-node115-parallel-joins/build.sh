#!/bin/bash
# build.sh OUT: build the probe's binaries at 3 and 4 codegen units and keep their objects
# in OUT/u3 and OUT/u4. Nothing is run.
set -eu
out=$1
here=$(dirname "$0")
export CARGO_TARGET_DIR=$PWD/$out/target CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps"
for units in 3 4; do
    rm -rf "$CARGO_TARGET_DIR"
    cargo +1.95.0 build -q --manifest-path "$here/probe/Cargo.toml" --locked --offline --release -j4 \
        --config "profile.release.package.parallel-joins.codegen-units=$units"
    mkdir -p "$out/u$units"
    find "$CARGO_TARGET_DIR/release/deps" \( -name 'wide-*.rcgu.o' -o -name 'pairs-*.rcgu.o' -o -name 'ids-*.rcgu.o' \) \
        -exec mv -t "$out/u$units" {} +
done
rm -rf "$CARGO_TARGET_DIR"
