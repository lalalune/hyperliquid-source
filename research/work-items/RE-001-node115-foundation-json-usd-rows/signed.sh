#!/usr/bin/env bash
# Share the signed map value across the two JSON key specializations.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$1
mkdir -p "$out/src"
cp "$here"/{Cargo.lock,build.sh} "$out/"
sed "s|path = \"\.\./|path = \"$here/../|g" "$here/Cargo.toml" >"$out/Cargo.toml"
for file in lib.rs main.rs; do
    sed 's/UserAndUsd,Hashes/UserAndUsd,Signed/' "$here/src/$file" >"$out/src/$file"
done
bash "$out/build.sh" "$out/target"
