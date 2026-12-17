#!/usr/bin/env bash
# Reuse the owned-send build and its locked owned-gov dependencies.
set -euo pipefail
out=${1:?fresh work directory}
send=${2:?owned-send build directory}
base=${3:?owned-gov build directory}
driver=research/work-items/RE-005-i3912-owned-gov/driver.rs
target=x86_64-unknown-linux-gnu
deps="$base/deps/$target/release/deps"
lib="$send/17/libnode115_alt_trading_action_serialize.rlib"
mkdir "$out"
args=()
for name in serde rmp_serde rmp tikv_jemallocator; do
    libs=("$deps"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
rustc +1.95.0 --version
sha256sum "$driver" "$lib"
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target" \
    -L "dependency=$deps" -L "dependency=$base/deps/release/deps" -Clto=thin -Csave-temps \
    --crate-name tagged_arm_rmp --extern "node115_alt_trading_action_serialize=$lib" \
    "${args[@]}" -Ccodegen-units=18 --out-dir "$out" "$driver"
nm -S --radix=d -C "$out/tagged_arm_rmp" | grep -E '::(EvmRawTxAction|BoleAction)>::serialize'
