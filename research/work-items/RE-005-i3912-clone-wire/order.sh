#!/bin/bash
# Compile a typed Order iterator and run the synthetic tests. Uses the locked jemalloc build.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$PWD/work/$1
d=$out/build/release/deps
items=$PWD/research/work-items
dir=$out/order
mkdir "$dir"
cp "$items/RE-001-i3912-payload-clones/probe/src"/{action,l1_map}.rs "$dir/"
cp "$items/RE-009-node115-abci-order-encoding/probe.rs" "$dir/main.rs"
patch --batch --fuzz=0 -d "$dir" -p0 < "$here/order.patch"
cd "$dir"
rustc +1.95.0 --edition=2021 --emit=obj -O -Coverflow-checks=yes -Ccodegen-units=3 -Clto=thin \
    -Cllvm-args=-threads=1 --crate-name=probe -L dependency="$d" \
    --extern tikv_jemallocator="$(echo "$d"/libtikv_jemallocator-*.rlib)" main.rs
rustc +1.95.0 --edition=2021 -O --test main.rs -o order-tests
./order-tests --test-threads=1
rustc +1.95.0 --edition=2021 -O --test "$here/clone_tests.rs" -o hip3-tests \
    -L dependency="$d" --extern node115_action_traits="$(echo "$d"/libnode115_action_traits-*.rlib)"
./hip3-tests --test-threads=1
