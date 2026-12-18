#!/bin/bash
set -euo pipefail
out=${1:?new work directory}
deps=${2:?dependencies of sibling packet}
lib=${3:?library directory of sibling packet}
p=$(dirname "$0")/../RE-005-i3912-rmp-action-input
mkdir "$out"
d=$deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency="$deps/release/deps"
    -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on --out-dir "$out" -Ccodegen-units=16)
for name in serde rmp_serde tikv_jemallocator; do
    libs=("$d"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    cfg+=(--extern "$name=${libs[0]}")
done
crate=node115_alt_trading_action_deserialize
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$lib/lib$crate.rlib" \
    -Clto=thin -Csave-temps -Cllvm-args=-threads=4 -Cllvm-args=-import-instr-limit=60 "$p/input.rs"
