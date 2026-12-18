#!/usr/bin/env bash
# Perturb the RMP hint cap and drop the second JSON caller.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$1
mkdir -p "$out/src"
cp "$here"/{Cargo.lock,build.sh} "$out/"
sed "s|path = \"\.\./|path = \"$here/../|g" "$here/Cargo.toml" >"$out/Cargo.toml"
cp "$here/src/lib.rs" "$out/src/"
sed '/black_box(second::/d; s/1 << 20/1 << 19/g' "$here/src/main.rs" >"$out/src/main.rs"
bash "$out/build.sh" "$out/target"
