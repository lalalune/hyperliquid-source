#!/bin/bash
# build.sh OUT: build the two probe crates at the settings below and keep the objects of their
# binaries in OUT/<key>. Nothing is run.
set -eu
out=$1
here=$(dirname "$0")
export CARGO_TARGET_DIR=$PWD/$out/target CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps"
build() { # key, crate directory, package, codegen units, binaries, cargo arguments
    local key=$1 crate=$2 package=$3 units=$4 bins=$5 bin
    shift 5
    rm -rf "$CARGO_TARGET_DIR"
    cargo +1.95.0 build -q --manifest-path "$here/$crate/Cargo.toml" --locked --offline --release -j4 \
        --config "profile.release.package.\"$package\".codegen-units=$units" "$@"
    mkdir -p "$out/$key"
    for bin in $bins; do
        find "$CARGO_TARGET_DIR/release/deps" -name "$bin-*.rcgu.o" -exec mv -t "$out/$key" {} +
    done
}
build joined probe list-writers 16 "infos" --features joined
build split probe list-writers 16 "links nested"
build records3 fields field-writers 3 "fields"
build records4 fields field-writers 4 "fields"
rm -rf "$CARGO_TARGET_DIR"
