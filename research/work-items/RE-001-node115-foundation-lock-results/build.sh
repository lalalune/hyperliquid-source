#!/usr/bin/env bash
set -eu
p=research/work-items/RE-001-node115-foundation-lock-results
out=$1
d=$2
r=$3
bash "${p%-results}-snapshot/build.sh" "$out/snapshot" "$d" "$r"
python3 -B - "$out" "${p%-results}-scopes/driver.rs" <<'PY'
from pathlib import Path
import sys
driver = Path(sys.argv[2]).read_text()
extra = """    black_box(scope(id, move || ret::<_, u64>(pick((x, v))), a));
    black_box(scope(id, move || ret::<_, (u64, f64)>((x, v)), a));
    black_box(scope(id, move || ret::<_, u64>(prefix(block)), a));
"""
assert driver.count('    let owned =') == 1
Path(sys.argv[1], 'driver.rs').write_text(driver.replace('    let owned =',extra+'    let owned ='))
PY
rustc +1.95.0 --crate-name driver --remap-path-prefix "$out=lock-results" --edition=2024 -C opt-level=3 -C overflow-checks=yes \
    -C save-temps --out-dir "$out" -L "dependency=$d" -L "dependency=$r" -C codegen-units=2 \
    -C lto=thin --extern "rayon_core=$(echo "$r"/librayon_core-*.rlib)" \
    --extern "rate=$out/snapshot/librate.rlib" "$out/driver.rs"
