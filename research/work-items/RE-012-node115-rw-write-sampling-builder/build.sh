#!/usr/bin/env bash
# Build the lock probe twice: with the profile stand-in, and with an opaque profile (control).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=$here/../RE-012-node115-rw-tracking-ctor
drop=$here/../RE-012-i3911-lock-drop
out=$1
mkdir -p "$out"
mkdir "$out/probe"
cp -R "$base"/boundary "$base"/model "$base"/src "$base"/Cargo.lock "$base"/Cargo.toml "$out/probe/"
rel=$(realpath --relative-to="$out/probe/model" "$here/../../../src")
sed -i "s|../../../../src/|$rel/|" "$out/probe/model/Cargo.toml"
cat "$drop/guard.rs" >> "$out/probe/boundary/src/lib.rs"
cp "$out/probe/boundary/src/lib.rs" "$out/boundary.rs"
cp "$here/lock.rs" "$out/probe/src/main.rs"
cd "$out"
export CARGO_TARGET_DIR="$PWD/target" CARGO_INCREMENTAL=0
export RUSTFLAGS='-C link-arg=-Wl,--emit-relocs'
build() {
    cat boundary.rs "$here/$2" > probe/boundary/src/lib.rs
    cargo +1.95.0 build --manifest-path probe/Cargo.toml --release --locked --offline -j 4
    cp target/release/rw-tracking "$1"
}
build regular profile.rs
build opaque profile-opaque.rs
