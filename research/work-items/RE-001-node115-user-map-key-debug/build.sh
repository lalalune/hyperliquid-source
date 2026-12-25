#!/bin/bash
set -eu
p=$(dirname "$0")
mkdir -p "$1"
rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes --crate-type=rlib \
    "$p/../RE-001-node115-l1shared-high-subbuilder/address.rs" --out-dir "$1"
for level in 2 3; do
    rustc +1.95.0 --edition=2024 -Copt-level=$level -Ccodegen-units=1 -Coverflow-checks=yes \
        --extern address="$1/libaddress.rlib" --emit=obj "$p/user.rs" -o "$1/key$level.o"
done
