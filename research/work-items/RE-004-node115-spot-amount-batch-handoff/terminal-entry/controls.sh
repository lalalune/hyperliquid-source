#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
src=src/node115-spot-scalar-conversions/src
mkdir -p "$tmp/a/b"
cp -r src/node115-u64-key-hash "$tmp/"
tmpdir=$tmp/a/b
cp "$src/indexed.rs" "$tmpdir"
export PYTHONPATH="$here/../quantity-accumulation"
build() {
    rustc --edition 2024 --crate-name node115_spot_scalar_conversions --crate-type rlib "$tmpdir/lib.rs" -o "$tmp/libspot.rlib"
    rustc --edition 2024 --extern node115_spot_scalar_conversions="$tmp/libspot.rlib" "$here/check.rs" -o "$tmp/check"
}
git show 6029f0f09a6241b4cb63a9655e665a2028d42fd3:"$src/lib.rs" > "$tmpdir/lib.rs"
if (build) 2>"$tmp/error"; then exit 1; fi
grep 'error\[E0599\]' "$tmp/error"
sed 's/clock = times\[1\]/clock = times[2]/' "$src/lib.rs" > "$tmpdir/lib.rs"
build
if python3 -B "$here/verify.py" "$tmp/check" >"$tmp/log" 2>&1; then exit 1; fi
grep 'AssertionError:' "$tmp/log"
