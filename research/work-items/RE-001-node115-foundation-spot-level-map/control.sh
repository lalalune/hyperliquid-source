#!/usr/bin/env bash
set -eu
src=$(dirname "$0")
base=work/price-unsigned-control
mkdir "$base"
mkdir "$base/src"
cp "$src"/{Cargo.toml,Cargo.lock,build.sh} "$base/"
sed -i 's@../../../src/@../../src/@g;s@../RE-008-alt-oracle-hip3-template/@../../research/work-items/RE-008-alt-oracle-hip3-template/@g' "$base/Cargo.toml"
cp "$src/src/main.rs" "$base/src/"
sed '/^pub fn read_price/,$d;s/NonZeroI64/NonZeroU64/' "$src/src/lib.rs" >"$base/src/lib.rs"
bash "$base/build.sh" "$base/out"
