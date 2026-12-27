#!/bin/sh
# build.sh OUT: compile the two harness crates and keep the post-ThinLTO objects in OUT (nothing is linked or run)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1/meta" "$1/row"; out=$(cd "$1" && pwd)
cd "$here/harness"
F="--edition 2024 -Copt-level=3 -Coverflow-checks=yes --target x86_64-unknown-linux-gnu -Crelocation-model=pic"
# the weight of a likely branch in the crate with the token table (default 2000) decides the order of two cold blocks
rustc +1.95.0 $F --crate-type rlib -Ccodegen-units=1 -Cembed-bitcode=yes -Cllvm-args=-likely-branch-weight=1024 --crate-name meta \
  --remap-path-prefix tokens/= --out-dir "$out/meta" tokens/l1/src/spot_meta.rs
rustc +1.95.0 $F --crate-type staticlib -Clto=thin -Csave-temps -Ccodegen-units=4 --out-dir "$out/row" --extern meta="$out/meta/libmeta.rlib" mapped.rs
rm -f "$out"/row/*.bc "$out"/row/*.a
