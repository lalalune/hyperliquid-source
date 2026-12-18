#!/bin/bash
set -eu
p=$(dirname "$0")
d=$PWD/work/$1
mkdir "$d"
sha256sum -c <<'HASH'
078e5d6b1a638c2642d48f4c360d5cdb114a634bb6e99f8783a0caa649743fdf  src/node115-base/src/l1_map.rs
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
cp "$p/types.rs" "$p/probe.rs" src/node115-base/src/l1_map.rs "$d/"
# Same adjacent comparison as RE-001-node115-alt-l1map-bulk.
if [[ ${2:-} != control ]]; then
    sed -i 's/rows.windows(2).any(|pair| pair\[0\].0 == pair\[1\].0)/rows.array_windows().any(|[a, b]| a.0 == b.0)/' "$d/l1_map.rs"
fi
cd "$d"
r=(rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0)
"${r[@]}" --crate-type=rlib types.rs
"${r[@]}" --crate-type=cdylib -Clto=thin -Ccodegen-units=16 -Csave-temps -Clinker=true \
    -Ldependency="$deps" --extern tikv_jemallocator="$jem" --extern types=libtypes.rlib probe.rs
