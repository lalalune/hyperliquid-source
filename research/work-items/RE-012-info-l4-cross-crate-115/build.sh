#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
d=${1:?fresh path under work}
[[ "$d" == work/* && ! -e "$d" ]]
mkdir -p "$d"/{main,control,alone}
cp research/work-items/RE-006-i3915-perp-rows/row.rs "$d"
python3 - "$d" <<'PY'
from pathlib import Path
import sys

out = Path(sys.argv[1])
src = Path("research/work-items/RE-012-info-l4-builders-115/snapshot.rs").read_text()
lo, hi = src.index("use std::collections"), src.index("#[repr(C)]")
(out / "maps.rs").write_text(src[lo:hi])
(out / "snapshot.rs").write_text(src[:lo] + "use maps::{SmallMap, Iter};\n" + src[hi:])
PY
flags=(+1.95.0 --edition=2024 --crate-type=rlib -O -Coverflow-checks=yes --cfg split "--remap-path-prefix=$d=l4")
rustc "${flags[@]}" -Ccodegen-units=2 --out-dir "$d" "$d/maps.rs"
for mode in alone main control; do
    if [[ $mode == main ]]; then cat "$p/side.rs" >> "$d/snapshot.rs"; fi
    rustc "${flags[@]}" -Ccodegen-units=3 --extern maps="$d/libmaps.rlib" --cfg "$mode" \
        --out-dir "$d/$mode" "$d/snapshot.rs"
    (cd "$d/$mode" && ar x libsnapshot.rlib && sha256sum *.o)
done
