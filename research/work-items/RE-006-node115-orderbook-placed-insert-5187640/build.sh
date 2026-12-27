#!/bin/sh
# build.sh OUT: compile the harness and keep the post-ThinLTO objects in OUT (nothing is linked or run).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
cd "$here/harness"
rustc +1.95.0 --edition 2024 --target x86_64-unknown-linux-gnu \
  --crate-name placedins --crate-type=bin \
  -Copt-level=3 -Clto=thin -Coverflow-checks=yes -Ccodegen-units=16 \
  -Crelocation-model=pic -Csave-temps -Clinker=true \
  main.rs -o "$out/placedins"
rm -f "$out"/*.bc "$out"/placedins
