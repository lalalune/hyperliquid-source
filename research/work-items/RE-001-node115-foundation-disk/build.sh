#!/usr/bin/env bash
set -eu
p=research/work-items/RE-001-node115-foundation-disk
out=$1
d=$2
t=$3
mkdir -p "$out"
opts=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C codegen-units=16
      -C save-temps --out-dir "$out" --remap-path-prefix "$out=supervision"
      -L "dependency=$t" --extern "sysinfo=$(echo "$t"/libsysinfo-*.rlib)")
rustc +1.95.0 --crate-name config --crate-type=rlib "${opts[@]}" "${p%-disk}-api-url/config.rs"
opts+=(--extern "config=$out/libconfig.rlib")
rustc +1.95.0 --crate-name sched --crate-type=rlib "${opts[@]}" "$p/driver.rs"
rustc +1.95.0 --crate-name watch "${opts[@]}" -C lto=thin -L "dependency=$out" -L "dependency=$d" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" \
    --extern "sched=$out/libsched.rlib" "${p%-disk}-supervision/main.rs"
