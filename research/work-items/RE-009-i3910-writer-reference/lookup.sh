#!/usr/bin/env bash
# Add the reconstructed transaction-location value to the existing Vec writer link.
set -euo pipefail
support=$(cd "$1" && pwd)
dest=$2
cgu=$3
root=$PWD/research/work-items
wave="$root/RE-005-node115-wave20-rmp-serde-a-census/harness/bin_vec/src"
lookup="$root/RE-009-i3910-archive-lookup-writer/code.rs"
mkdir "$dest"
cp "$wave/"*.rs "$dest/"
sed -n '/^use serde::Serialize;/,/^type Output/{/^type Output/!p;}' "$lookup" >"$dest/lookup.rs"
cat >>"$dest/lookup.rs" <<'RS'

pub fn retain() {
    use std::hint::black_box;
    let encode: fn(&EvmTxLookup) -> _ = rmp_serde::to_vec;
    let named: fn(&EvmTxLookup) -> _ = rmp_serde::to_vec_named;
    black_box((encode, named));
}
RS
sed -i 's/^fn main() {/mod lookup;\nfn main() {\n    lookup::retain();/' "$dest/main.rs"
cd "$dest"
db="$support/deps/release/deps"
evm="$support/evm/release/deps"
args=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units="$cgu" -Clto=thin -Csave-temps
      -Cllvm-args=-threads=1 -L "dependency=$db" -L "dependency=$evm" -Awarnings)
for pkg in serde rmp_serde tikv_jemallocator;do
    case $pkg in tikv_jemallocator) root=$db;;*)root=$evm;;esac
    m=("$root"/lib$pkg-*.rlib)
    test "${#m[@]}" = 1
    args+=(--extern "$pkg=${m[0]}")
done
rustc "${args[@]}" --crate-name=hl_w20_rsa_vecbin main.rs -o app
mkdir objects
cp app.*.rcgu.o objects/
nm -Sn app |grep -E 'EvmTxLookup.*serialize|13write_map_len|15write_array_len|9write_str17h|10write_uint17h' | cut -c1-118
