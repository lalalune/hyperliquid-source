#!/bin/bash
set -euo pipefail
p=research/work-items/RE-001-node115-l1-ownership
out=$(mktemp -d "$PWD/work/l1-ownership.XXXXXX")
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for build in first second; do
    export CARGO_TARGET_DIR="$out/$build"
    (cd research/work-items/RE-008-alt-exchange-book-records/harness &&
        cargo +1.95.0 build --release -j 4 --offline --locked)
done
rustc +1.95.0 -O -C lto=thin -C codegen-units=4 -C overflow-checks=yes --crate-type=staticlib "$p/tif.rs" -o "$out/tif.a"
object=$(ar t "$out/tif.a" | grep '^tif\.tif\..*\.rcgu.o$')
ar p "$out/tif.a" "$object" >"$out/tif.o"
python3 "$p/compare.py" "$out"/{first,second}/release/deps "$out/tif.o"
