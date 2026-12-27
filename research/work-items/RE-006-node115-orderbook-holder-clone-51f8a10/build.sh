#!/bin/sh
# build.sh OUT: compile the harness and keep the post-ThinLTO objects in OUT (nothing is linked or run)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"; out=$(cd "$1" && pwd)
cd "$here/harness"
rustc +1.95.0 --edition 2024 -Copt-level=3 -Coverflow-checks=yes --target x86_64-unknown-linux-gnu -Ccodegen-units=4 -Clto=thin -Csave-temps \
  -Clinker=true --crate-name holder_clone --out-dir "$out" main.rs
rm -f "$out"/*.bc
