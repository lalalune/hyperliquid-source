#!/usr/bin/env bash
set -eu
out=$1
src=$(dirname "$0")
mkdir -p "$out"
flags=(--edition=2024 -Copt-level=3 -Ccodegen-units=16 -Coverflow-checks=yes --out-dir "$out")
rustc +1.95.0 --crate-type rlib "${flags[@]}" -Clto=thin "$src/backend.rs"
flags+=(--extern backend="$out/libbackend.rlib")
rustc +1.95.0 --crate-type rlib "${flags[@]}" -Clto=thin "$src/wallet.rs"
flags+=(--extern wallet="$out/libwallet.rlib")
d=$2
flags+=(-L "dependency=$d" --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)")
rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps "$src/driver.rs"
rustc +1.95.0 "${flags[@]}" --crate-name checks --test "$src/driver.rs"
"$out/checks" --test-threads=1
