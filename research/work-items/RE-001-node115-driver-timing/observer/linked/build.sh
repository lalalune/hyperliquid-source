#!/bin/bash
# Use the locked driver-timing build's dependencies. Never load the cdylib.
set -eu
p=$(dirname "$0")
lib=$1/reader/release/deps
mkdir -p "$2"
deps=()
for name in chrono anyhow node115_base tikv_jemallocator; do
    files=("$lib"/lib"$name"-*.rlib)
    test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
    deps+=(--extern "$name=${files[0]}")
done
flags=(-Ccodegen-units=1)
if [[ ${3:-} == split ]]; then flags=(--cfg split -Ccodegen-units=3); fi
rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes -Clto=thin -Csave-temps \
    --crate-type=cdylib "${flags[@]}" --out-dir "$2" "${deps[@]}" -L "dependency=$lib" "$p/observer.rs"
