#!/usr/bin/env bash
set -eu
p=research/work-items/RE-001-node115-foundation-handoff
out=$1
d=$2
t=$3
r=$4
l=$5
mkdir -p "$out"
opts=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C codegen-units=16
      -C save-temps --out-dir "$out" --remap-path-prefix "$out=worker"
      -L "dependency=$l"
      -L "dependency=$r" --extern "tracing=$(echo "$l"/libtracing-*.rlib)"
      --extern "futures_util=$(echo "$r"/libfutures_util-*.rlib)"
      --extern "rustc_hash=$(echo "$r"/librustc_hash-*.rlib)"
      --extern "parking_lot=$(echo "$t"/libparking_lot-*.rlib)"
      -L "dependency=$t" --extern "tokio=$(echo "$t"/libtokio-*.rlib)")
rustc +1.95.0 --crate-name sched --crate-type=rlib "${opts[@]}" "$p/driver.rs"
rustc +1.95.0 --crate-name watch "${opts[@]}" -C lto=thin -L "dependency=$d" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" \
    --extern "sched=$out/libsched.rlib" "${p%-handoff}-worker/main.rs"
