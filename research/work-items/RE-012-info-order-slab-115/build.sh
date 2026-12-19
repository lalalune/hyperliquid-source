#!/usr/bin/env bash
# MIT Rust #115 projections. Build each row with distinct and merged scales.
set -euo pipefail
d=${1:?fresh output under work}
[[ "$d" == work/* && ! -e "$d" ]]
for m in perp spot; do
    out=$d/$m
    mkdir -p "$out"/{shared,distinct}
    if [[ $m == perp ]]; then
        cp research/work-items/RE-006-i3915-perp-rows/{slab,market,row,children}.rs "$out/"
        file=$out/market.rs
    else
        cp research/work-items/RE-006-i3915-slab-row/slab.rs "$out/"
        file=$out/slab.rs
    fi
    for mode in shared distinct; do
        if [[ $mode == distinct ]]; then
            python3 - "$file" <<'PY'
import sys
from pathlib import Path
path = Path(sys.argv[1])
s = path.read_text()
assert s.count(" / POW[") == 2 and s.count("fn amount(") == 1
s = s.replace("fn amount(", """#[used] static SIZES: [f64; 256] = POW;
#[used] static PRICES: [f64; 256] = POW;
fn amount(""")
path.write_text(s.replace(" / POW[", " / SIZES[", 1).replace(" / POW[", " / PRICES[", 1))
PY
        fi
        flags=(--edition 2024 -Copt-level=3 -Coverflow-checks=yes)
        rustc +1.95.0 "${flags[@]}" --crate-type staticlib -Crelocation-model=pic \
            -Clto=thin -Ccodegen-units=4 -Csave-temps --out-dir "$out/$mode" "$out/slab.rs"
    done
    rustc +1.95.0 "${flags[@]}" --test "$out/slab.rs" -o "$out/tests"
    "$out/tests"
done

out=$d/perp
cp research/work-items/RE-006-i3915-perp-rows/trigger.rs "$out/"
rustc +1.95.0 "${flags[@]}" -Crelocation-model=pie --crate-type=rlib -Cembed-bitcode=yes \
    research/work-items/RE-006-i3915-trailing-text/amount.rs --out-dir "$out"
for mode in borrowed copied; do
    mkdir "$out/$mode"
    if [[ $mode == copied ]]; then
        python3 - "$out/trigger.rs" <<'PY'
import sys
from pathlib import Path
path = Path(sys.argv[1])
s = path.read_text().replace('struct Trigger', '#[derive(Clone, Copy)]\nstruct Trigger')
s = s.replace('trigger: Trigger(n, ..),', 'trigger: trigger @ Trigger(n, ..),')
path.write_text(s.replace('&t.trigger, m', '&trigger, m'))
PY
    fi
    rustc +1.95.0 "${flags[@]}" -Crelocation-model=pic --crate-type=staticlib \
        -Ccodegen-units=4 -Clto=thin -Csave-temps --out-dir "$out/$mode" \
        --extern amount="$out/libamount.rlib" "$out/trigger.rs"
done
rustc +1.95.0 "${flags[@]}" --test --extern amount="$out/libamount.rlib" "$out/trigger.rs" -o "$out/trigger-tests"
"$out/trigger-tests"

out=$d/spot
for mode in named temporary; do
    mkdir "$out/$mode"
    python3 - "$out/trigger.rs" "$mode" <<'PY'
from pathlib import Path
import sys
p=Path('research/work-items/RE-006-i3915-trigger-row/trigger.rs')
s=p.read_text().replace('fn amount(', '#[used] static SIZES: [f64; 256] = POW;\n#[used] static PRICES: [f64; 256] = POW;\nfn amount(')
s=s.replace(' / POW[',' / SIZES[',1).replace(' / POW[',' / PRICES[')
s=s.replace('struct Trigger','#[derive(Clone, Copy)]\nstruct Trigger')
s=s.replace('trigger: Trigger(n, ..),','trigger: trigger @ Trigger(n, ..),').replace('&t.trigger, m','&trigger, m')
s=s.replace('#[inline(never)]\nfn describe','#[inline(always)]\nfn describe')
s=s[:s.index('// Preserve the borrowed')]+s[s.index('#[cfg(test)]\nuse tests'):]
s=s[:s.index('    fn at(tokens')]+'''    let direction = if side ^ t.2 { "above" } else { "below" };
    format!("Price {} {}", direction, amount::Amount(price(m, i, t.0)))
}
'''+s[s.index('#[inline(never)]\nunsafe fn normal'):]
if sys.argv[2] == 'temporary':
    s = s.replace('let sym = key(m, i);\n    let coin = Coin(name(&sym));', 'let coin = Coin(name(&key(m, i)));')
Path(sys.argv[1]).write_text(s)
PY
    rustc +1.95.0 "${flags[@]}" -Crelocation-model=pic --crate-type=staticlib \
        -Ccodegen-units=4 -Clto=thin -Csave-temps --out-dir "$out/$mode" \
        --extern amount="$d/perp/libamount.rlib" "$out/trigger.rs"
done
rustc +1.95.0 "${flags[@]}" --test --extern amount="$d/perp/libamount.rlib" "$out/trigger.rs" -o "$out/trigger-tests"
"$out/trigger-tests"
