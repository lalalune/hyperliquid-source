#!/usr/bin/env bash
set -euo pipefail
profile=$1
out=$2
src=src/node115-l1-block-number-precompile/vendor/bytes-1.11.1/src
probe=$(dirname "$0")/owners.rs
test ! -e "$out"
mkdir -p "$out"
rustc +1.95.0 -vV
sha256sum "$probe" "$src/bytes.rs" "$src/bytes_mut.rs" "$src/lib.rs"
args=(--target x86_64-unknown-linux-gnu -Ccodegen-units=1 -Copt-level="$profile" -Coverflow-checks=yes)
rustc +1.95.0 --edition=2021 "${args[@]}" --crate-type=rlib --crate-name bytes --cfg 'feature="std"' "$src/lib.rs" -o "$out/libbytes.rlib"
rustc +1.95.0 --edition=2024 "${args[@]}" --crate-type=lib --emit=obj --crate-name archive_bytes --extern "bytes=$out/libbytes.rlib" "$probe" -o "$out/owners.o"
if [[ $(uname -sm) == "Linux x86_64" ]]; then
    rustc +1.95.0 --edition=2024 "${args[@]}" --test --crate-name archive_bytes --extern "bytes=$out/libbytes.rlib" "$probe" -o "$out/tests"
    "$out/tests" --test-threads=1
fi
