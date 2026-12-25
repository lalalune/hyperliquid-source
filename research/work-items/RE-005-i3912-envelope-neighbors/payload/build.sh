#!/usr/bin/env bash
# RE-005 #3912. Two native object builds in separate empty directories.
set -euo pipefail
export CARGO_NET_OFFLINE=true
P=research/work-items/RE-005-i3912-envelope-neighbors/payload
SV=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
MP=research/work-items/RE-007-i3916-risk-tier-content
D="$PWD/work/envnb"
mkdir -p "$D"
rustc +1.95.0 --version --verbose
cargo +1.95.0 build --manifest-path "$SV/Cargo.toml" --offline --locked --release -j1 \
    --target-dir "$D/target" --target x86_64-unknown-linux-gnu -p tikv-jemallocator
cargo +1.95.0 build --manifest-path "$MP/Cargo.toml" --offline --locked --release -j1 \
    --target-dir "$D/exact" -p serde -p serde_json -p rmp-serde
deps="$D/exact/release/deps"
sv="$D/target/x86_64-unknown-linux-gnu/release"
s=("$deps"/libserde-*.rlib)
r=("$deps"/librmp_serde-*.rlib)
[[ $# -eq 0 && ${#s[@]} -eq 1 && ${#r[@]} -eq 1 ]]
trials=$(mktemp -d "$D/payload.XXXXXXXX")
for trial in 1 2; do
    dir="$trials/$trial"
    mkdir "$dir"
    python3 -B "$P/compiler.py" compose "$dir"
    (cd "$dir" && rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Clto=thin \
        -Cllvm-args=-threads=1 --emit=obj --crate-name probe -Ccodegen-units=16 \
        -L "dependency=$deps" -L "dependency=$sv/deps" -L "dependency=$D/target/release/deps" \
        --extern "serde=$s" --extern "rmp_serde=$r" --extern "tikv_jemallocator=$sv/libtikv_jemallocator.rlib" main.rs)
    python3 -B "$P/compiler.py" check "$dir"
done
cmp "$trials/1/selected.o" "$trials/2/selected.o"
