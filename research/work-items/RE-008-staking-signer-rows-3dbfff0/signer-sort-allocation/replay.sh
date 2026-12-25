#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
base=$(dirname "$p")
d=$(mktemp -d work/signer-alloc.XXXXXX)
rustc -Vv
objdump --version | head -1
python3 -V
sha256sum "$base"/{bridge,probe}.rs "$base/signer-sort-dispatch/check.py"
for run in a b; do
    mkdir "$d/$run"
    cp "$base"/{bridge,probe}.rs "$d/"
    (
        cd "$d/$run"
        rustc --edition=2024 -O -Coverflow-checks=yes -Ccodegen-units=8 --crate-type=rlib ../bridge.rs
        rustc --edition=2024 --crate-name=p -O -Coverflow-checks=yes -Ccodegen-units=16 -Crelocation-model=pic ../probe.rs --crate-type=cdylib -Clto=thin -Csave-temps -Clinker=true -Cllvm-args=-threads=2 --extern bridge=libbridge.rlib
    )
    python3 -B "${1:-$p/compare.py}" "$d/$run" >"$d/$run.log"
done
cmp "$d/a.log" "$d/b.log"
cat "$d/a.log"
echo 'two independent builds agree'
