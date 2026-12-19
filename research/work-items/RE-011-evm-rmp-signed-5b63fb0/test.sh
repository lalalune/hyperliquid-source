#!/usr/bin/env bash
set -eu
here=$(cd "$(dirname "$0")" && pwd)
deps=$1/target/release/deps
args=()
for name in evm_ser_wire serde rmp_serde alloy_primitives; do
    lib=("$deps"/lib"$name"-*.rlib)
    test "${#lib[@]}" = 1
    args+=(--extern "$name=${lib[0]}")
done
rustc +1.95.0 --edition=2021 --test -Copt-level=3 -Coverflow-checks=y -Clto=thin \
    -Ldependency="$deps" "${args[@]}" "$here/checks.rs" -o "$1/check"
"$1/check" --test-threads=1
