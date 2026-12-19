#!/bin/bash
set -euo pipefail
export CARGO_BUILD_JOBS=4
out=${1:?fresh directory under work}
test ! -e "$out"
mkdir -p "$out"
p=research/work-items/RE-007-risk-spot-clearinghouse-dispatch
bash "$p/run.sh" >"$out/spot.log" 2>"$out/build.log"
cmp "$out/spot.log" "$p/offline.log"
dir=$(head -1 "$out/build.log")
for variant in a c; do
    folder="$out/$variant/x86_64-unknown-linux-gnu/release/deps"
    mkdir -p "$folder"
    for obj in "$dir/$variant"/probe.probe.*rcgu.o "$dir/$variant"/probe.state.*rcgu.o; do
        test -f "$obj"
        ln -s "$PWD/$obj" "$folder/${obj##*/}.rcgu.o"
    done
done
