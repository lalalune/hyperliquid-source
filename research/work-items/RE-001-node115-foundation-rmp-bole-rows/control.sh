#!/usr/bin/env bash
# Use the original type path without bringing the row library into the binary.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$1
mkdir -p "$out/src"
cp "$here"/{Cargo.lock,build.sh} "$out/"
sed "s|path = \"\.\./|path = \"$here/../|g" "$here/Cargo.toml" >"$out/Cargo.toml"
cp "$here/src/lib.rs" "$out/src/"
sed 's/use row_reads::BoleUserState;/use alt_state_decode::book::BoleUserState;/' \
    "$here/src/main.rs" >"$out/src/main.rs"
bash "$out/build.sh" "$out/target"
