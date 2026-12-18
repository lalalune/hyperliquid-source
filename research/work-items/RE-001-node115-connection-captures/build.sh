#!/bin/bash
set -eu
src=$(dirname "$0")
mkdir -p "$1"
flags=(+1.95.0 --edition=2024 -O -Coverflow-checks=yes -Ccodegen-units=1 --crate-type=rlib)
rustc "${flags[@]}" "$src/shared.rs" --out-dir "$1"
for mode in normal wrong short; do
    rustc "${flags[@]}" "$src/tasks.rs" --extern shared="$1/libshared.rlib" \
        --cfg "$mode" --emit=obj -o "$1/$mode.o"
done
