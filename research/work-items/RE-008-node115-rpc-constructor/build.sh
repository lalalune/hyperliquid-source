#!/usr/bin/env bash
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "$1")
mkdir "$out"
echo 'adb52e9ef0beca4a79183eda8304bef9b51247dc1c98f7a84578f3cc4ed1ee25  src/net-utils/Cargo.lock' | sha256sum -c -
CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_LTO=thin \
    cargo +1.95.0 build -j4 --release --offline --locked --manifest-path src/net-utils/Cargo.toml \
    --features channels --target-dir "$out/target"
deps="$out/target/release/deps"
tokio=("$deps"/libtokio-*.rlib)
test "${#tokio[@]}" = 1
cd "$packet"
rustc +1.95.0 -Vv
rustc +1.95.0 --edition=2021 --crate-type=rlib -Copt-level=0 -Cembed-bitcode=yes --out-dir="$out" up.rs
for variant in base same_mode wrong_limit; do
    mkdir "$out/$variant"
    cfg=()
    if [ "$variant" != base ]; then cfg=(--cfg "$variant"); fi
    rustc +1.95.0 --edition=2021 --crate-type=cdylib --emit=obj -Copt-level=3 -Ccodegen-units=4 \
        -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=4 --extern up="$out/libup.rlib" \
        --extern tokio="${tokio[0]}" -Ldependency="$deps" --out-dir="$out/$variant" "${cfg[@]}" rpc.rs
done
