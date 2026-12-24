#!/usr/bin/env bash
# Usage: bash build.sh OUT   (OUT: directory below work/)
# Keeps the objects under OUT/<build>/ and removes the target directories.
set -euo pipefail
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
out=$1
here=$(dirname "$0")
export CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps"
build() { # crate directory, package, codegen units, prefix of the objects to keep
    export CARGO_TARGET_DIR=$PWD/$out/target
    local deps=$CARGO_TARGET_DIR/release/deps
    mkdir -p "$out/$1" "$deps"
    cargo +1.95.0 build -q --manifest-path "$here/$1/Cargo.toml" --locked --offline --release -j4 \
        --config "profile.release.package.\"$2\".codegen-units=$3"
    find "$deps" -name "$4*.rcgu.o" -exec mv -t "$out/$1" {} +
    rm -rf "$CARGO_TARGET_DIR"
}
build cache checkpoint-hash-cache 2 checkpoint_hash_cache-
build accept node_port_accept 16 node_port_accept-
build reader deadline-exchange 2 node115_nested_certificate_decision-
build connect connect-poll 2 connect_poll-
