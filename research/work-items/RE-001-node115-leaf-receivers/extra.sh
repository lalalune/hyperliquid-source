#!/usr/bin/env bash
# First build the two locked inputs per the forwarders packet.
set -eu
p=$(dirname "$0")
b=$1/blake3/release
c=$1/chrono/release
mkdir -p "$1/extra"
r=(rustc +1.95.0 --edition=2021 --crate-type=lib -Copt-level=3 -Coverflow-checks=yes
    -Ccodegen-units=1 -L "dependency=$b/deps" -L "dependency=$c/deps"
    --extern "chrono=$c/libchrono.rlib" --out-dir "$1/extra")
"${r[@]}" --extern "blake3=$b/libblake3.rlib" --crate-name leaves "$p/writers.rs"
"${r[@]}" --emit=obj --extern "leaves=$1/extra/libleaves.rlib" --extern "constructor=$1/libconstructor.rlib" "$p/extra.rs"
