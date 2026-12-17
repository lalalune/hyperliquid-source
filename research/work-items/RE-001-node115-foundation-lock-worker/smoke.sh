#!/usr/bin/env bash
set -eu
p=research/work-items/RE-001-node115-foundation-lock-worker
out=$1
rustc +1.95.0 --edition=2024 -C opt-level=3 -C overflow-checks=yes -C lto=thin \
    -L "dependency=$2" -L "dependency=$3" --extern "rate=$out/librate.rlib" \
    --extern "rayon_core=$(echo "$3"/librayon_core-*.rlib)" -o "$out/smoke" "$p/smoke.rs"
"$out/smoke" 2> "$out/smoke.log"
python3 -B - "$out/smoke.log" <<'PY'
import sys
from pathlib import Path

lines = Path(sys.argv[1]).read_text().splitlines()
if len(lines) != 3:
    raise SystemExit('wrong report count')
for count, line in zip((1, 2, 4), lines, strict=True):
    if not (line.startswith('[error] unexpected rayon thread index @@ [self: LockId')
            and 'worker-test' in line and '] @ [stack: [LockLocation' in line
            and line.endswith(f']] n_occurrences={count}')):
        raise SystemExit('unexpected worker report')
print('Outside and permitted worker calls silent. Four disallowed calls ran and reported 1, 2, 4.')
PY
