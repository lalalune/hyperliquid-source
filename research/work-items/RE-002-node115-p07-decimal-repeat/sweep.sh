#!/bin/sh
# Control: rebuild the harness with rust_decimal at N codegen units and survey the five targets.
# Usage from the repository root: sh sweep.sh OUT N...
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
shift
rm -rf "$out/h"
cp -r "$here/harness" "$out/h"
for n in "$@"; do
    sed -i "/package.rust_decimal/{n;s/.*/codegen-units = $n/}" "$out/h/Cargo.toml"
    (cd "$out/h" && RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/t" \
        cargo +1.95.0 build --release --locked --offline >/dev/null 2>&1)
    echo "rust_decimal codegen-units = $n"
    python3 "$here/census.py" --survey "$out/t/release/deps"
    find "$out/t/release/deps" -name "rdd-*" -delete
done
