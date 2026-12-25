#!/usr/bin/env bash
# Pass a read-only Linux cargo target and a matching archive-block rlib.
set -euo pipefail
deps=$1/x86_64-unknown-linux-gnu/release/deps
host=$1/release/deps
src=$(dirname "$0")/contracts.rs
out=$3
mkdir "$out"
rustc +1.95.0 -vV
args=()
for crate in alloy_primitives serde rmp_serde node115_archive_block; do
    if [[ $crate == node115_archive_block ]]; then
        lib=$2
    else
        lib=$(echo "$deps/lib$crate"-*.rlib)
    fi
    test -f "$lib"
    sha256sum "$lib"
    args+=(--extern "$crate=$lib")
done
sha256sum "$src"
rustc +1.95.0 --edition=2024 --test -Copt-level=2 -Ccodegen-units=1 \
    -Clto=thin -Cllvm-args=-threads=1 -Coverflow-checks=yes \
    -L "dependency=$host" -L "dependency=$deps" \
    "$src" -o "$out/check" "${args[@]}"
"$out/check" --nocapture --test-threads=1
