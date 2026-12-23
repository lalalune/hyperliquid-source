#!/bin/bash
set -euo pipefail
p=research/work-items/RE-001-node115-m-foundation-a
d=$(mktemp -d work/foundation-a.XXXXXXXX)
trap 'rm -rf "$d"' EXIT
echo '92e1b4a9fc789ac6f75a1f50d034b079959c85fdbf2395e54ac895dcf24ac1e2  src/node115-base/src/l1_map.rs' | sha256sum -c -
sed 's/rows.windows(2).any(|pair| pair\[0\].0 == pair\[1\].0)/rows.array_windows().any(|[a, b]| a.0 == b.0)/' src/node115-base/src/l1_map.rs > "$d/l1_map.rs"
cp "$p/"{probe,types}.rs "$d/"
(
  cd "$d"
  r=(rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0)
  "${r[@]}" --crate-type=rlib types.rs
  "${r[@]}" --crate-type=cdylib -Clto=thin -Ccodegen-units=16 -Csave-temps -Clinker=true --extern types=libtypes.rlib probe.rs
)
python3 -B "$p/build.py" "$d"
python3 -B "$p/check.py" "$d" | tee "$d/offline.log"
for file in body.bin evidence.json candidate.json offline.log; do cmp "$d/$file" "$p/$file"; done
(cd "$p" && sha256sum -c MANIFEST.sha256)
