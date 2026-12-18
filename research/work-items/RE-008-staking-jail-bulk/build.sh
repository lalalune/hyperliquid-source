#!/bin/bash
set -eu
p=$(dirname "$0")
d=$PWD/work/$1
mkdir "$d"
sha256sum -c <<'HASH'
7180922b58065b40af18735596b9aa4266b81d8093c5768bce8115d62fe081a7  src/node115-risk-outcome-rmp/Cargo.lock
HASH
export CARGO_TARGET_DIR="$d"
export RUSTFLAGS="-C symbol-mangling-version=v0"
target=x86_64-unknown-linux-gnu
cargo +1.95.0 build --manifest-path src/node115-risk-outcome-rmp/Cargo.toml \
  --release --locked --offline --target "$target" -j4 -p tikv-jemallocator
deps=$d/$target/release/deps
jem=("$deps"/libtikv_jemallocator-*.rlib)
[[ ${#jem[@]} == 1 && -f $jem ]]
cp "$p/probe.rs" "$d/"
cd "$d"
for units in 8 7; do
  mkdir "$units"
  rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 \
    --out-dir "$units" --crate-type=cdylib -Clto=thin -Ccodegen-units="$units" -Csave-temps \
    -Clinker=true -Ldependency="$deps" --extern tikv_jemallocator="$jem" probe.rs
done
