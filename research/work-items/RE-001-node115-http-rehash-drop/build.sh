#!/bin/bash
set -eu
p=$(dirname "$0")
deps=$1/release/deps
libs=("$deps"/libhttp-*.rlib)
test "${#libs[@]}" = 1
rustc +1.95.0 --edition=2024 -Copt-level=3 -Ccodegen-units=1 -Coverflow-checks=yes \
  --extern http="${libs[0]}" -Ldependency="$deps" --emit=obj "$p/pool.rs" -o "$1/pool.o"
