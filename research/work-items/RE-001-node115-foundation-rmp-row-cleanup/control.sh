#!/usr/bin/env bash
# Remove retained value drops, keeping the visitor and its wire types unchanged.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$1
mkdir -p "$out/src"
cp "$here"/{Cargo.lock,build.sh} "$out/"
sed "s|path = \"\.\./|path = \"$here/../|g" "$here/Cargo.toml" >"$out/Cargo.toml"
cp "$here/src/lib.rs" "$out/src/"
sed '/black_box(std::ptr::drop_in_place/d' "$here/src/main.rs" >"$out/src/main.rs"
bash "$out/build.sh" "$out/target"
