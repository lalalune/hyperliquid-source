#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-001-i3906-foundation-rebuild-removal-iterator
out=${1:?new output directory below work}
d=${2:?existing offline dependencies directory}
test ! -e "$out"
base=("$d"/libnode115_base-*.rlib)
alloc=("$d"/libtikv_jemallocator-*.rlib)
test "${#base[@]}" = 1 && test "${#alloc[@]}" = 1
for units in 8 10; do
    mkdir -p "$out/drop-$units"
    rustc +1.95.0 --crate-name rmprobe --edition=2024 -Copt-level=3 \
        -Coverflow-checks=yes -Crelocation-model=pie -Clto=thin \
        -Ccodegen-units="$units" -Csave-temps -L "dependency=$d" \
        --extern "node115_base=${base[0]}" --extern "tikv_jemallocator=${alloc[0]}" \
        --cfg drop --out-dir "$out/drop-$units" "$p/probe.rs"
done
