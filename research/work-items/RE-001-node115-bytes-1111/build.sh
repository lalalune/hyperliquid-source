#!/bin/bash
# build.sh OUT: build the two crates at the settings below and keep the objects of their binaries
# in OUT/<key>. rustc shortens a long object name at its front, so the crate name may follow a
# hash. Nothing is run.
set -eu
out=$1
here=$(dirname "$0")
export CARGO_TARGET_DIR=$PWD/$out/target CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps"
deps=$CARGO_TARGET_DIR/release/deps
build() { # key, crate directory, package, codegen units, binary
    mkdir -p "$out/$1" "$deps"
    find "$deps" -name '*.rcgu.o' -delete
    rm -rf "$CARGO_TARGET_DIR/release/.fingerprint/$3"-*
    cargo +1.95.0 build -q --manifest-path "$here/$2/Cargo.toml" --locked --offline --release -j4 \
        --config "profile.release.package.\"$3\".codegen-units=$4"
    find "$deps" \( -name "$5-*.rcgu.o" -o -name "*-*.$5-*.rcgu.o" -o -name "$5.$5.*.rcgu.o" \) -exec mv -t "$out/$1" {} +
    find "$deps" -name '*.bc' -delete
}
build evm2 evm evm-drops 2 evm_drops
build evm16 evm evm-drops 16 evm_drops
rm -rf "$CARGO_TARGET_DIR"
build hex16 hex hl_i11389_alloy_hex14 16 alloy_codecs
rm -rf "$CARGO_TARGET_DIR"
