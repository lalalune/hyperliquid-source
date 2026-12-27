#!/bin/sh
# build.sh OUT: build the harness; the post-ThinLTO objects stay in OUT. Nothing that was built is run.
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=$1
mkdir -p "$out"
flags="--edition=2024 -Copt-level=3 -Coverflow-checks=yes --target x86_64-unknown-linux-gnu --out-dir $out"
rustc +1.95.0 $flags --crate-type=rlib --crate-name=maps -Ccodegen-units=2 "$here/harness/maps.rs"
# "true" stands for the linker: only the objects are wanted
rustc +1.95.0 $flags --crate-type=bin --crate-name=main -Ccodegen-units=16 -Clto=thin -Csave-temps -Clinker=true \
    --extern "maps=$out/libmaps.rlib" "$here/harness/main.rs"
