#!/bin/bash
set -eu
packet=$(dirname "$0")
root=$(mktemp -d work/round-vector.XXXXXXXX)
for side in first second; do
    dir=$root/$side
    deps=$1/$side/release/deps
    alloc=("$deps"/libtikv_jemallocator-*.rlib)
    test "${#alloc[@]}" = 1
    mkdir -p "$dir"
    cp "$packet/probe.rs" "$dir/"
    sed 's/Self::Large(rows) => rows.next(),/Self::Large(rows) => step(rows),/' \
        src/node115-base/src/l1_map.rs >"$dir/l1_map.rs"
    cat >>"$dir/l1_map.rs" <<'RS'

#[inline(never)]
pub fn step<'a,K,V>(it:&mut btree_map::Iter<'a,K,V>)->Option<(&'a K,&'a V)>{it.next()}
RS
    for variant in control probe; do
        units=2
        if test "$variant" = probe; then units=8; fi
        rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes --crate-name round \
            -Ccodegen-units="$units" -Clto=thin -Clink-arg=-Wl,--emit-relocs \
            -L dependency="$deps" --extern tikv_jemallocator="${alloc[0]}" "$dir/probe.rs" -o "$dir/$variant"
    done
done
echo "$root"
