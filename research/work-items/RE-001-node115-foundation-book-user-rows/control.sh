#!/usr/bin/env bash
set -eu
src=$(dirname "$0")
base=work/book-drop-control
mkdir "$base"
mkdir "$base/src"
cp "$src"/{Cargo.toml,Cargo.lock,build.sh} "$base/"
sed -i 's@../../../src/@../../src/@g;s@../RE-008-alt-oracle-hip3-template/@../../research/work-items/RE-008-alt-oracle-hip3-template/@g' "$base/Cargo.toml"
cp "$src/src/lib.rs" "$base/src/"
sed '/^fn main() {/a\    black_box(std::ptr::drop_in_place::<Value> as unsafe fn(_));' "$src/src/main.rs" >"$base/src/main.rs"
bash "$base/build.sh" "$base/out"
