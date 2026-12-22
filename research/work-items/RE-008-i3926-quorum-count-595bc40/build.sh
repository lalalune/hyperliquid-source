#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
mkdir "$1"
cp "$p"/{weights,node}.rs "$1/"
cd "$1"
args=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes)
"${args[@]}" --crate-type rlib -Ccodegen-units=1 weights.rs
for units in 2 3 4; do
    mkdir "u$units"
    "${args[@]}" -Csave-temps -Ccodegen-units="$units" --extern weights=libweights.rlib --out-dir="u$units" node.rs
    nm -S "u$units"/node.node*.rcgu.o |grep ' T quorum$'
done
for variant in cap inclusive; do
    mkdir "$variant"
    case "$variant" in
        cap) sed 's/0\.7/0.6/' node.rs >"$variant/node.rs" ;;
        inclusive) sed 's/n as f64 > f/n as f64 >= f/' node.rs >"$variant/node.rs" ;;
    esac
    (cd "$variant" && "${args[@]}" -Csave-temps -Ccodegen-units=3 --extern weights=../libweights.rlib node.rs)
done
