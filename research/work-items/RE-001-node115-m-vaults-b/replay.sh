#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-m-vaults-b
d=work/m-vaults-b
mkdir -p "$d"
export TMPDIR="$PWD/$d"
rustc +1.95.0 --edition=2021 --crate-type=cdylib -Copt-level=3 -Clto=fat -Ccodegen-units=1 --emit=obj,link --out-dir "$d" "$p/expected.rs"
python3 "$p/check.py" >"$d/offline.log"
for file in offline.log tables.bin records.json candidates.json; do
    cmp "$p/$file" "$d/$file"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
