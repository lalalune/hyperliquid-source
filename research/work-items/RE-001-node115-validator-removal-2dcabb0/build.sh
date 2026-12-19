#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-validator-removal-2dcabb0
m=research/work-items/RE-001-node115-alt-vote-maps/src
a=research/work-items/RE-001-node115-alt-vote-ordering/src/action.rs
w=$1
mkdir -p "$w"
bash research/work-items/RE-001-node115-foundation-vote-collector-cfg/build.sh "$w/deps"
d="$w/deps/x86_64-unknown-linux-gnu/release/deps"
base=("$d"/libbase_types-*.rlib)
alloc=("$d"/libtikv_jemallocator-*.rlib)
test "${#base[@]}" = 1 && test "${#alloc[@]}" = 1
cp "$a" "$w/"
cp "$m"/bin/*.rs "$w/retain.rs"
# The 304-byte specialization never demotes. Use the existing entry limit
# instead of applying the narrow-row limit unconditionally.
sed 's/self.demote_if_small(MIN_TREE_LEN)/self.demote_if_small(Self::ENTRY_LIMIT \/ 2)/' \
    "$m/l1_map.rs" >"$w/l1_map.rs"
# Substitute the 128-byte tracker for the ordering probe's vote stand-in.
sed -e '/^#\[path/d' -e '/^#\[repr(C)\]/,/^);/d' \
    -e 's/=> Vote;/=> Tracker;/g;s/Action, Vote)>/Action, Tracker)>/' "$m/lib.rs" >"$w/lib.rs"
cat "$p/tracker.rs" >>"$w/lib.rs"
flags=(+1.95.0 --edition=2024 --target x86_64-unknown-linux-gnu -Csymbol-mangling-version=v0
       -Coverflow-checks=yes -Copt-level=3 -Ldependency="$d" --extern base_types="$base"
       --extern tikv_jemallocator="$alloc")
for n in 16 4; do
    o="$w/$n"
    mkdir -p "$o"
    rustc "${flags[@]}" -Ccodegen-units=$n --crate-type=rlib --crate-name=vote_maps \
        --out-dir "$o" "$w/lib.rs"
    rustc "${flags[@]}" -Ccodegen-units=4 --crate-type=bin -Clto=thin -Csave-temps \
        --extern vote_maps="$o/libvote_maps.rlib" --out-dir "$o" "$w/retain.rs"
done
