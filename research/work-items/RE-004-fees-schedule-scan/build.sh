#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
out=work/fees-schedule-scan
rustc +1.95.0 -Vv
(cd "$p" && sha256sum model.rs)
flags=(--edition 2021 -O -Coverflow-checks=yes -Csymbol-mangling-version=v0)
for run in a b; do
    mkdir -p "$out/$run"
    rustc +1.95.0 "${flags[@]}" --crate-type lib -Csave-temps --out-dir "$out/$run" "$p/model.rs"
done
rustc +1.95.0 "${flags[@]}" --test "$p/model.rs" -o "$out/tests"
"$out/tests" --test-threads=1 | sed -e 's/; finished in .*//' -e '/^$/d'
mkdir -p "$out/control"
python3 - "$p/model.rs" "$out/control/model.rs" <<'PY'
from pathlib import Path
import sys
src = Path(sys.argv[1]).read_text()
Path(sys.argv[2]).write_text(src[:src.index('    let mut state')] + """
    scan(&mut prefix.chain(extra.map(|(_, value)| value)))
}

#[inline(never)]
fn scan<'a>(values: &mut impl Iterator<Item=&'a f64>) -> bool {
    values.any(|x| !x.is_finite())
}
""")
PY
rustc +1.95.0 "${flags[@]}" --crate-type lib -Csave-temps --out-dir "$out/control" "$out/control/model.rs"
