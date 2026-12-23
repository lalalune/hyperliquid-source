#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
root=work/${1:?fresh directory}
mkdir "$root"
# Reuse the MIT conversion and the prior oracle row model. Only the order
# derives and the consuming collection type change in the row model.
maps=research/work-items/RE-001-vote-map-3bcbb10
rows=research/work-items/RE-007-node115-oracle-kind-rows/harness/src/kinds.rs
sed '/^pub type Digest/,$d' "$maps/lib.rs" >"$root/lib.rs"
sed -e '/^#\[cfg(test)/,$d' -e '/^\/\/!/d' \
    -e 's/Debug, PartialEq/Debug, Eq, Ord, PartialOrd, PartialEq/g' \
    -e 's/pub fn rows(id: \&u64) -> Vec<(Key, Value)>/pub fn collect(id: \&u64) -> L1Map<Key, Value>/' \
    "$rows" >>"$root/lib.rs"
for units in 16 8 4; do
    out="$root/oracle-$units"
    mkdir "$out"
    flags=(--edition=2021 -O --target x86_64-unknown-linux-gnu -Ccodegen-units="$units"
           -Csymbol-mangling-version=v0 -Coverflow-checks=yes --out-dir "$out" -Cembed-bitcode=yes)
    rustc +1.95.0 "${flags[@]}" --crate-name state --crate-type rlib "$root/lib.rs"
    rustc +1.95.0 "${flags[@]}" --crate-name driver --crate-type bin -Csave-temps -Clto=thin \
        -Clinker=true --extern state="$out/libstate.rlib" "$maps/driver.rs"
done
