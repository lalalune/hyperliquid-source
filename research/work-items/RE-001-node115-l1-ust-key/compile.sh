#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
for x in a b; do
    d="$1/$x"
    mkdir -p "$d"
    rustc +1.95.0 -O -C overflow-checks=y -C lto=thin -C codegen-units=4 \
        -C save-temps -Clinker=true --out-dir "$d" "$p/field.rs"
done
