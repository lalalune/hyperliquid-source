#!/usr/bin/env bash
# Run from the repository root. No target execution, linking or network access.
set -euo pipefail
export CARGO_NET_OFFLINE=true
P=research/work-items/RE-005-i3912-envelope-neighbors
SV=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
MP=research/work-items/RE-007-i3916-risk-tier-content
D="$PWD/work/envnb"
mkdir -p "$D"
rustc +1.95.0 --version --verbose
cargo +1.95.0 build --manifest-path "$SV/Cargo.toml" --offline --locked --release -j1 \
    --target-dir "$D/target" --target x86_64-unknown-linux-gnu \
    -p chrono -p rmp-serde -p tiny-keccak -p serde -p tikv-jemallocator \
    -p ethers-core -p anyhow -p bytes
cargo +1.95.0 build --manifest-path "$MP/Cargo.toml" --offline --locked --release -j1 \
    --target-dir "$D/exact" -p serde -p serde_json -p rmp-serde
deps="$D/exact/release/deps"
sv="$D/target/x86_64-unknown-linux-gnu/release"
s=("$deps"/libserde-*.rlib)
r=("$deps"/librmp_serde-*.rlib)
sj=("$deps"/libserde_json-*.rlib)
[[ $# -eq 0 && ${#s[@]} -eq 1 && ${#r[@]} -eq 1 && ${#sj[@]} -eq 1 ]]
flags=(--edition=2021 -O -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=1
       -Clinker=true -Csave-temps --crate-name probe -Ccodegen-units=16
       -L "dependency=$deps" -L "dependency=$sv/deps" -L "dependency=$D/target/release/deps"
       --extern "serde=$s" --extern "rmp_serde=$r" --extern "tikv_jemallocator=$sv/libtikv_jemallocator.rlib"
       --extern "ethers_core=$sv/libethers_core.rlib" --extern "tiny_keccak=$sv/libtiny_keccak.rlib"
       --extern "chrono=$sv/libchrono.rlib" --extern "serde_json=$sj" --extern "bytes=$sv/libbytes.rlib"
       --extern "anyhow=$sv/libanyhow.rlib")
trials=$(mktemp -d "$D/rebuild.XXXXXXXX")
for unit in prefix; do
    for trial in 1 2; do
        dir="$trials/$unit-$trial"
        mkdir -p "$dir"
        python3 -B "$P/extract.py" compose "$unit" "$dir"
        (cd "$dir" && rustc +1.95.0 "${flags[@]}" main.rs)
        python3 -B "$P/extract.py" select "$unit" "$dir"
    done
    cmp "$trials/$unit-1/selected.o" "$trials/$unit-2/selected.o"
    python3 -B "$P/extract.py" check "$unit" "$trials/$unit-1"
done
