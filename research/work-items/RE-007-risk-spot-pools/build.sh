#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
mkdir -p "$1"
args=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1 "$p/fill.rs")
rustc "${args[@]}" --emit=obj -o "$1/fill.o"
rustc "${args[@]}" --test -o "$1/tests"
"$1/tests" --test-threads=1
