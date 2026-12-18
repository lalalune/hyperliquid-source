#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d "$PWD/work/block-summary.XXXXXXXX")
rustc +1.95.0 -Vv
flags=(+1.95.0 --edition=2021 -Adead_code -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=3)
for mode in first second parent wrap; do
    (
        mkdir "$tmp/$mode"
        cd "$tmp/$mode"
        python3 -B "$here/model.py" "$mode"
        rustc "${flags[@]}" -Ccodegen-units=1 --crate-type=rlib rules.rs
        rustc "${flags[@]}" -Ccodegen-units=16 -Crelocation-model=pie --emit=obj --extern=rules=librules.rlib node.rs
    )
done
python3 -B "$here/compare.py" "$tmp"
