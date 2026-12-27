#!/bin/sh
# build.sh OUT: compile the harness and keep the post-ThinLTO objects in OUT (nothing is linked or run)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"; out=$(cd "$1" && pwd)
cd "$here/harness"
rustc +1.95.0 --edition=2024 --crate-name rows --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes \
  -Ccodegen-units="${UNITS:-9}" -Clto=thin -Csymbol-mangling-version=v0 -Csave-temps -Clinker=true -o "$out/rows" main.rs
