#!/usr/bin/env bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
root=src/node115-l1-block-number-precompile/vendor/bytes-1.11.1/src
out=${1:?new empty output directory}
mkdir "$out"
rustc +1.95.0 -vV
rustc +1.95.0 --target x86_64-unknown-linux-gnu -Ccodegen-units=1 -Copt-level=3 -Coverflow-checks=yes \
    --edition=2021 --crate-type=rlib --crate-name bytes --cfg 'feature="std"' \
    "$root/lib.rs" -o "$out/libbytes.rlib"
member=$(ar t "$out/libbytes.rlib" | grep 'rcgu.o$')
ar p "$out/libbytes.rlib" "$member" >"$out/bytes.o"
python3 -B "$p/capture.py" "$out/bytes.o"
