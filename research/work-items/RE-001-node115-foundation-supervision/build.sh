#!/usr/bin/env bash
set -eu
p=research/work-items/RE-001-node115-foundation-supervision
out=$1
d=$2
t=$3
mkdir -p "$out"
opts=(--edition=2021 -C opt-level=3 -C overflow-checks=yes -C codegen-units=16
      -C save-temps --out-dir "$out" --remap-path-prefix "$out=supervision"
      -L "dependency=$t" --extern "tokio=$(echo "$t"/libtokio-*.rlib)")
rustc +1.95.0 --crate-name sched --crate-type=rlib "${opts[@]}" "$p/driver.rs"
rustc +1.95.0 --crate-name watch "${opts[@]}" -C lto=thin -L "dependency=$d" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" \
    --extern "sched=$out/libsched.rlib" "$p/main.rs"
rustc +1.95.0 --crate-name checks --edition=2021 -C overflow-checks=yes --test -o "$out/checks" \
    -L "dependency=$t" --extern "tokio=$(echo "$t"/libtokio-*.rlib)" "$p/checks.rs"
"$out/checks" --test-threads=1
