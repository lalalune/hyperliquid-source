#!/bin/bash
# build.sh OUT: build the probe's two binaries at 3 and 8 codegen units and keep their objects
# in OUT/u3 and OUT/u8. Nothing is run.
set -eu
out=$1
here=$(dirname "$0")
export CARGO_TARGET_DIR=$PWD/$out/target CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps"
for units in 3 8; do
    rm -rf "$CARGO_TARGET_DIR"
    cargo +1.95.0 build -q --manifest-path "$here/probe/Cargo.toml" --locked --offline --release -j4 \
        --config "profile.release.package.row-scans.codegen-units=$units"
    mkdir -p "$out/u$units"
    find "$CARGO_TARGET_DIR/release/deps" \( -name 'row_scans-*.rcgu.o' -o -name 'window_rows-*.rcgu.o' \) \
        -exec mv -t "$out/u$units" {} +
done
rm -rf "$CARGO_TARGET_DIR"
