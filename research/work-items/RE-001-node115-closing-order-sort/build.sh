#!/bin/bash
# build.sh OUT: build the probe with its sorts crate at 2 and at 3 codegen units and keep the
# probe's objects in OUT/u2 and OUT/u3. Nothing is run.
set -eu
out=$1
here=$(dirname "$0")
export CARGO_TARGET_DIR=$PWD/$out/target CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps"
for units in 2 3; do
    rm -rf "$CARGO_TARGET_DIR"
    cargo +1.95.0 build -q --manifest-path "$here/probe/Cargo.toml" --locked --offline --release -j4 \
        --config "profile.release.package.sorts.codegen-units=$units"
    mkdir -p "$out/u$units"
    find "$CARGO_TARGET_DIR/release/deps" -name 'probe-*.rcgu.o' -exec mv -t "$out/u$units" {} +
done
rm -rf "$CARGO_TARGET_DIR"
