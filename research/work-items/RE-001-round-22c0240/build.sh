#!/bin/bash
set -eu
packet=$(dirname "$0")
base=research/work-items/RE-001-node115-alt-vote-ordering
root=$(mktemp -d work/round-pair.XXXXXXXX)
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes)
for side in first second; do
    dir=$root/$side
    deps=$1/$side/release/deps
    alloc=("$deps"/libtikv_jemallocator-*.rlib)
    test "${#alloc[@]}" = 1
    mkdir -p "$dir/lib"
    cp "$packet/probe.rs" "$dir/"
    cp "$base"/src/{action,l1_map}.rs "$dir/lib/"
    sed 's/^mod action;/pub mod action;/' "$base/src/lib.rs" >"$dir/lib/ordering.rs"
    sed -e 's/self.demote_if_small(MIN_TREE_LEN);/self.demote_if_small(Self::ENTRY_LIMIT \/ 2);/' \
        -e 's/Self::Large(rows) => rows.next(),/Self::Large(rows) => step(rows),/' \
        src/node115-base/src/l1_map.rs >"$dir/l1_map.rs"
    cat >>"$dir/l1_map.rs" <<'RS'

#[inline(never)]
pub fn step<'a,K,V>(it:&mut btree_map::Iter<'a,K,V>)->Option<(&'a K,&'a V)>{it.next()}
RS
    cp "$base/base-types/src/lib.rs" "$dir/types.rs"
    echo 'pub fn sorted(items: &[Address])->std::collections::BTreeSet<Address>{items.iter().copied().collect()}' >>"$dir/types.rs"
    cat >>"$dir/types.rs" <<'RS'
#[derive(Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
pub struct Digest(pub [u8;32]);
pub fn sorted_digest(items: &[Digest])->std::collections::BTreeSet<Digest>{items.iter().copied().collect()}
RS
    rustc +1.95.0 "${flags[@]}" --crate-type=lib --crate-name base_types \
        "$dir/types.rs" -o "$dir/libbase_types.rlib"
    rustc +1.95.0 "${flags[@]}" --crate-type=lib --crate-name vote_ordering -Ccodegen-units=2 \
        --extern base_types="$dir/libbase_types.rlib" "$dir/lib/ordering.rs" -o "$dir/libvote_ordering.rlib"
    sed '/<\[V\]>::sort/d' "$dir/probe.rs" >"$dir/control.rs"
    for variant in control probe; do
        rustc +1.95.0 "${flags[@]}" --crate-name round -Ccodegen-units=5 -Clto=thin -Clink-arg=-Wl,--emit-relocs \
            -L dependency="$dir" --extern base_types="$dir/libbase_types.rlib" --extern vote_ordering="$dir/libvote_ordering.rlib" \
            -L dependency="$deps" --extern tikv_jemallocator="${alloc[0]}" "$dir/$variant.rs" -o "$dir/$variant"
    done
done
echo "$root"
