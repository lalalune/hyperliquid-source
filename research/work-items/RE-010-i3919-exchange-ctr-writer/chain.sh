#!/usr/bin/env bash
# Start with a completed build.sh tree. Outputs are only used as ELF objects.
set -euo pipefail
p=$(dirname "$0")
s=research/work-items/RE-010-i3919-exchange-locus-sinks
r=research/work-items/RE-010-i3919-exchange-counter-fields
q=research/work-items/RE-010-i3919-exchange-ctr-writer
out=$1/chain
d=$1/release/deps
mkdir "$out"
{
    sed 's/n: u64,/n: Count,/' "$s/locus.rs"
    sed 's/: u64,/: Value,/g' "$r/group.rs"
    cat "$p/chain.rs" "$q/ctr.rs"
} >"$out/locus.rs"
args=(--edition=2021 -O -Coverflow-checks=yes -L "dependency=$d" -L "dependency=$1/stamp"
      -L "dependency=$1/borrow" -L "dependency=$1/encoder" -L "dependency=$out"
      --extern "serde=$(echo "$d"/libserde-*.rlib)" --extern "rmp_serde=$1/encoder/librmp_serde.rlib"
      --out-dir "$out")
rustc +1.95.0 "${args[@]}" -Cembed-bitcode=yes --crate-type=rlib --extern "chrono=$1/stamp/libchrono.rlib" "$out/locus.rs"
rustc +1.95.0 "${args[@]}" -Ccodegen-units=8 -Csave-temps -Clto=thin -Clinker=true \
    --crate-name borrow --extern "locus=$out/liblocus.rlib" "$p/roots.rs"
