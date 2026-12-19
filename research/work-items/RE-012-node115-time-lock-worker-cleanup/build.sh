#!/usr/bin/env bash
# Pass a fresh output directory and one of the time-lock directory builds.
set -euo pipefail
here=$(dirname "$0")
out=$1
deps=$2/target/release/deps
mkdir -p "$out"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1
       -Clto=thin -Csave-temps -Ldependency="$deps" --out-dir="$out"
       --extern anyhow="$(echo "$deps"/libanyhow-*.rlib)"
       --extern tikv_jemallocator="$(echo "$deps"/libtikv_jemallocator-*.rlib)")
rustc +1.95.0 "${flags[@]}" -Cembed-bitcode=yes --crate-type=rlib \
    "$here/../RE-001-node115-foundation-curl/backend.rs"
rustc +1.95.0 "${flags[@]}" --crate-type=staticlib \
    --extern backend="$out/libbackend.rlib" "$here/worker.rs"
