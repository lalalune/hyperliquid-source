#!/bin/bash
set -euo pipefail
p=research/work-items/RE-004-node115-m-assets-a
mkdir -p work
d=$(mktemp -d work/m-assets-a.XXXXXXXX)
export PYTHONDONTWRITEBYTECODE=1
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes)
{
rustc +1.95.0 --version
rustc +1.95.0 "${flags[@]}" --crate-type=lib --emit=obj "$p/wire.rs" -o "$d/wire.o"
python3 "$p/check.py" "$d"
rustc +1.95.0 "${flags[@]}" --test "$p/wire.rs" -o "$d/tests"
"$d/tests" --test-threads=1 | sed -E '/^$/d;s/finished in .*/finished/'
} | tee "$d/offline.log"
for f in body.bin comparison.json candidate.json offline.log; do
    if [[ ${1:-} == --record ]]; then cp "$d/$f" "$p/$f"; else cmp "$d/$f" "$p/$f"; fi
done
