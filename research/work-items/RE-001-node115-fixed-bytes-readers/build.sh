#!/bin/bash
# build.sh OUT: build the two binaries of the harness at 2, 3 and 5 codegen units and keep
# their objects in OUT/u2, OUT/u3 and OUT/u5. Nothing is run.
set -eu
out=$1
here=$(dirname "$0")
export CARGO_TARGET_DIR=$PWD/$out/target CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps"
deps=$CARGO_TARGET_DIR/release/deps
for units in 2 3 5; do
    mkdir -p "$out/u$units" "$deps"
    find "$deps" -name 'str*.o' -delete
    rm -rf "$CARGO_TARGET_DIR/release/.fingerprint/fixed_bytes"-*
    cargo +1.95.0 build -q --manifest-path "$here/harness/Cargo.toml" --locked --offline --release -j4 \
        --config "profile.release.package.fixed_bytes.codegen-units=$units"
    find "$deps" \( -name 'strings-*.rcgu.o' -o -name 'stream-*.rcgu.o' \) -exec mv -t "$out/u$units" {} +
done
rm -rf "$CARGO_TARGET_DIR"
