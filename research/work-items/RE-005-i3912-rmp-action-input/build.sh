#!/bin/bash
set -euo pipefail
out=${1:?new work directory}
deps=${2:?new dependency directory}
p=$(dirname "$0")
# Reuse the two non-inlined payload readers and the locked RE-010 dependencies.
bash research/work-items/RE-005-i3912-action-decode-outlined/build.sh "$out" "$deps"
mkdir "$out/input"
d=$deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency="$deps/release/deps"
    -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on --out-dir "$out/input" -Ccodegen-units=16)
for name in serde rmp_serde tikv_jemallocator; do
    libs=("$d"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    cfg+=(--extern "$name=${libs[0]}")
done
crate=node115_alt_trading_action_deserialize
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" \
    -Clto=thin -Csave-temps -Cllvm-args=-threads=4 "$p/input.rs"
