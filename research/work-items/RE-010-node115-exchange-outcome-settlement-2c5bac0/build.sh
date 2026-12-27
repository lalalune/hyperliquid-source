#!/bin/sh
# build.sh OUT: compile the harness and keep the post-ThinLTO objects in OUT (nothing is linked or run)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"; out=$(cd "$1" && pwd)
cd "$here/harness"
flags="+1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16"
rustc $flags --crate-type rlib --crate-name other -o "$out/libother.rlib" other.rs
rustc $flags -Clto=thin -Csave-temps -Clinker=true --extern other="$out/libother.rlib" -o "$out/settle" settle.rs
