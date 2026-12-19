#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
d=work/blocking-115/${1:?build directory}
dep="$d/target/release/deps"
o="$d/split"
mkdir "$o"
sed -e '/^#\[global_allocator\]/,+1d' -e 's/fn main()/pub fn retain_all()/' "$p/main.rs" >"$o/lib.rs"
sed 's/::retain()/::retain_all()/' research/work-items/RE-001-node115-foundation-blocking-handoff/driver.rs >"$o/main.rs"
flags=(-L "dependency=$dep" --edition=2021 -C opt-level=3 -C codegen-units=1 -C overflow-checks=yes -C save-temps --out-dir "$o")
rustc +1.95.0 --crate-name blocking --crate-type rlib "${flags[@]}" \
    -Cllvm-args=-inline-threshold=240 -C embed-bitcode=yes \
    --extern "blocking_probe=$(echo "$dep"/libblocking_probe-*.rlib)" \
    --extern "anyhow=$(echo "$dep"/libanyhow-*.rlib)" \
    --extern "tokio=$(echo "$dep"/libtokio-*.rlib)" "$o/lib.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -L "dependency=$o" -C lto=thin \
    --extern "tikv_jemallocator=$(echo "$dep"/libtikv_jemallocator-*.rlib)" \
    --extern "blocking=$o/libblocking.rlib" "$o/main.rs"
