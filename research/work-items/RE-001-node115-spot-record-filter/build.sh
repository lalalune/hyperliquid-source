#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
mkdir "$1"
rustc +1.95.0 --edition 2024 -O -Coverflow-checks=yes -Csymbol-mangling-version=v0 \
   -Clto=thin -Csave-temps -Ccodegen-units=16 -Clinker=true "$p/filter.rs" --out-dir "$1"
