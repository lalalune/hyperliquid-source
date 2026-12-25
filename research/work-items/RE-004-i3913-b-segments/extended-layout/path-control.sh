#!/bin/bash
# Run after build.sh with the output directory as argument.
set -euo pipefail
root=$PWD
out=$1
base=src/node115-fees/segments
aliasdir=$out/path-control
mkdir -p "$aliasdir/src" "$out/fees"
cp "$base"/src/{lib,main}.rs "$aliasdir/src/"
cp "$base"/Cargo.lock "$aliasdir/"
sed "s|$root/src/node115-fees\"|../fees\"|" "$out/$base/Cargo.toml" >"$aliasdir/Cargo.toml"
# Same dependency files, only the fees package root changes. Resolve its
# own dependencies to the original checkout, not to a second tree.
ln -s "$root/src/node115-fees/src" "$out/fees/src"
sed "s|path = \"../|path = \"$root/src/|g" src/node115-fees/Cargo.toml >"$out/fees/Cargo.toml"
cd "$aliasdir"
export RUSTFLAGS="-C save-temps -Crelocation-model=static"
export CARGO_HOME="$out/alias/home" CARGO_TARGET_DIR="$out/alias"
cargo +1.95.0 build -v --locked --offline --release -j3 >"$out/alias.log" 2>&1
cargo +1.95.0 test -v --locked --offline --release -j3 >"$out/alias-release.log" 2>&1
cargo +1.95.0 test -v --locked --offline -j3 >"$out/alias-dev.log" 2>&1
