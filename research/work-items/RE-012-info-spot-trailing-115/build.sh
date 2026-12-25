#!/usr/bin/env bash
set -euo pipefail
d=${1:?fresh directory under work}
[[ "$d" == work/* && ! -e "$d" ]]
mkdir -p "$d"/{base,late}
cp research/work-items/RE-006-i3915-trailing-price/mapped.rs "$d/base/"
python3 - "$d" <<'PY'
from pathlib import Path
import sys
# Adapt the repository's MIT spot order projections for the info-api callers.
d = Path(sys.argv[1])
s = (d/'base/mapped.rs').read_text()
t = Path('research/work-items/RE-006-i3915-trigger-row/trigger.rs').read_text()
s = s[:s.index('fn key(')] + t[t.index('fn key('):t.index('const POW')] + s[s.index('const POW'):]
s = s.replace('Coin(key(m, i))', 'Coin(name(&key(m, i)))')
s = s.replace('fn amount(', '''#[used]
static SIZES: [f64; 256] = POW;
#[used]
static PRICES: [f64; 256] = POW;
fn amount(''')
s = s.replace(' / POW[', ' / SIZES[', 1)
s = s.replace('fn price(m: &Meta, index: usize, n: u64) -> f64 {', '''fn price(m: &Meta, index: usize, n: u64) -> f64 {
    n as f64 / scale(m, index)
}
fn scale(m: &Meta, index: usize) -> f64 {''').replace('n as f64 / POW[', 'PRICES[')
# Check the scale while constructing the row. Delay division until after kind().
s = s.replace('        cloid,\n        ..', '        ..')
s = s.replace('    Row {\n        coin,', '''    let divisor;
    let cloid;
    Row {
        coin,''')
s = s.replace('        price: price(m, i, limit),\n        amount: size,', '''        amount: {
            divisor = scale(m, i);
            size
        },''')
s = s.replace('        name: unsafe { kind(k, v) },', '''        name: {
            cloid = t.cloid;
            unsafe { kind(k, v) }
        },
        price: limit as f64 / divisor,''')
(d/'late/mapped.rs').write_text(s)
PY
flags=(--edition 2024 -Copt-level=3 -Coverflow-checks=yes)
for mode in base late; do
    (cd "$d/$mode"
     rustc +1.95.0 "${flags[@]}" --crate-type staticlib -Crelocation-model=pic -Clto=thin -Ccodegen-units=4 mapped.rs
     ar x libmapped.a $(ar t libmapped.a | grep '^mapped\.mapped\.')
     sha256sum mapped.rs *.o)
done
rustc +1.95.0 "${flags[@]}" --test "$d/late/mapped.rs" -o "$d/limits"
"$d/limits"
# Keep lookup in its own ThinLTO input. Only its branch weights differ.
for weight in 2000 1024 1200; do
    dir="$d/$weight"
    mkdir "$dir"
    python3 - "$d/late/mapped.rs" "$dir" <<'PY'
from pathlib import Path
import sys
s, d = Path(sys.argv[1]).read_text(), Path(sys.argv[2])
a, b = s.index('#[repr(C)]\npub struct Meta'), s.index('#[repr(u8)]')
meta = s[a:b]
for field in ('pairs', 'tokens', 'outcomes'):
    meta = meta.replace('    ' + field + ':', '    pub ' + field + ':')
i, j = s.index('fn token('), s.index('#[used]')
(d/'meta.rs').write_text(meta + 'pub ' + s[i:j])
(d/'mapped.rs').write_text(s[:a] + 'use meta::{Meta, token};\n' + s[b:i] + s[j:])
PY
    (cd "$dir"
     rustc +1.95.0 "${flags[@]}" --crate-type rlib -Ccodegen-units=1 -Cembed-bitcode=yes \
         -Crelocation-model=pic -Cllvm-args="-likely-branch-weight=$weight" meta.rs
     rustc +1.95.0 "${flags[@]}" --crate-type staticlib -Ccodegen-units=4 -Clto=thin \
         -Crelocation-model=pic -Cllvm-args=-likely-branch-weight=2000 --extern meta=libmeta.rlib mapped.rs
     ar x libmapped.a $(ar t libmapped.a | grep '^mapped\.\(mapped\|meta\)\.')
     sha256sum mapped.rs meta.rs *.o)
done
