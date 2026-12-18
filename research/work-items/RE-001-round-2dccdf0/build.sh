#!/bin/bash
set -eu
d=$(dirname "$0")
root=$(mktemp -d work/round-map.XXXXXXXX)
for side in first second; do
    votes="$1/$side"
    deps="$2/$side/release/deps"
    alloc=("$deps"/libtikv_jemallocator-*.rlib)
    test "${#alloc[@]}" = 1
    dir="$root/$side"
    mkdir "$dir"
    cp "$d/probe.rs" "$dir/"
    for variant in current wide; do
        if test "$variant" = current; then
            cp src/node115-base/src/l1_map.rs "$dir/"
        else
            sed -i 's/self.demote_if_small(MIN_TREE_LEN);/self.demote_if_small(Self::ENTRY_LIMIT \/ 2);/' "$dir/l1_map.rs"
        fi
        rustc +1.95.0 --edition=2024 --crate-name round -Copt-level=3 -Coverflow-checks=yes \
            -Ccodegen-units=8 -Clto=thin -Clink-arg=-Wl,--emit-relocs \
            -L dependency="$votes" --extern vote_ordering="$votes/libvote_ordering.rlib" \
            -L dependency="$deps" --extern tikv_jemallocator="${alloc[0]}" \
            "$dir/probe.rs" -o "$dir/$variant"
    done
done
echo "$root"
