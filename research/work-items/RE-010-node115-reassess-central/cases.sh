#!/bin/bash
set -eu
p=$(dirname "$0")
out=$(mktemp -d work/central-fees.XXXXXXXX)
python3 -B - "$p" >"$out/base.rs" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from census import base_code
code = base_code()
print(code[code.index("pub mod l1x"):])
PY
rustc +1.95.0 --edition=2024 --crate-name base --crate-type lib "$out/base.rs" -o "$out/libbase.rlib"
rustc +1.95.0 --edition=2024 --test "$p/central.rs" --extern base="$out/libbase.rlib" -o "$out/check"
"$out/check"
