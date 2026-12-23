#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
(cd "$q/.." && sha256sum --quiet -c MANIFEST.sha256)
python3 "$q/prepare.py"
rustc +1.95.0 -Vv
(
    cd work/i3908/float
    for n in 1 2; do
        rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes --crate-name scale --crate-type rlib --emit="obj=scale$n.o,link=libscale$n.rlib" l1/src/lib.rs
    done
    cmp scale1.o scale2.o
    ar p libscale1.rlib "$(ar t libscale1.rlib | grep -E '\.o$')" | cmp scale1.o -
    sha256sum scale?.o
)
w=work/i3908/float
rustc +1.95.0 --edition=2021 -O "$q/cases.rs" --extern scale="$w/libscale1.rlib" -o "$w/cases"
"$w/cases" > "$w/values"
python3 -B "$q/place.py"
