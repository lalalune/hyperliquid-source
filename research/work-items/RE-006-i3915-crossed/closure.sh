#!/usr/bin/env bash
# MIT. Run from the repository root. Separate Rust crates keep the
# indexed-map search and hybrid ring-search code-generation boundaries.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
lib=src/node115-risk-spot-hold-reserve/vendor
rel=src/node115-risk-spot-hold-release/vendor
vendor=/home/ubuntu/hl/code_Mainnet/z_vendor
rust=(rustc +1.95.0 --edition=2021 -Awarnings -O -Coverflow-checks=yes
      -Ccodegen-units=1 --crate-type=rlib -L "$out" --out-dir "$out")
for name in equivalent-1.0.3 hashbrown-0.15.2; do
    "${rust[@]}" --crate-name "${name%-*}" \
        --remap-path-prefix="$lib/$name=$vendor/$name" "$lib/$name/src/lib.rs"
done
"${rust[@]}" --crate-name indexmap --remap-path-prefix="$rel/indexmap-2.10.0=$vendor/indexmap" \
    --cfg 'feature="std"' --extern equivalent --extern hashbrown="$out/libhashbrown.rlib" \
    "$rel/indexmap-2.10.0/src/lib.rs"
cd "$here"
configuration=(-Ccodegen-units=1)
if [[ "${2:-}" = central ]]; then
    configuration=(-Ccodegen-units=16 -Cllvm-args=-tail-dup-placement=false)
fi
rustc +1.95.0 --crate-type=rlib --edition=2024 -Awarnings -O -Coverflow-checks=yes \
    -Ccodegen-units=1 -Crelocation-model=pie --out-dir "$out" lookup.rs
rustc +1.95.0 --edition=2024 -Awarnings -O -Coverflow-checks=yes "${configuration[@]}" \
    -Clto=thin --crate-type=bin -L "$out" --out-dir "$out" --extern indexmap \
    -Crelocation-model=pie -Csave-temps -Cllvm-args=-threads=2 --extern lookup \
    -Cllvm-args=-cold-callsite-rel-freq=0 prod.rs
