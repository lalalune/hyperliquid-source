#!/bin/bash
set -eu
root=$1
p=research/work-items/RE-001-node115-residual-twap-json
for pass in first repeat; do
    for market in Perp Spot; do
        d=$root/state-$pass-$market
        mkdir "$d"
        cp -R "$root/$pass-$market/harness" "$d/"
        h=$d/harness
        sed "s/Spot/$market/g" "$p/roots.rs" >"$h/src/main.rs"
        python3 - "$h/src/twap.rs" "$p/state.rs" "$market" <<'PY'
import sys
from pathlib import Path
path = Path(sys.argv[1])
s = path.read_text()
i = s.index('pub struct TwapState<M>')
a, b = s.rindex('#[derive(Serialize)]', 0, i), s.index('}', i)+1
fields = '\n'.join(line for line in s[i:b].splitlines() if '#[serde' not in line)
code = Path(sys.argv[2]).read_text()
if sys.argv[3] == 'Perp':
    # The 821-byte writer calls a fixed-key E helper.
    start = code.index('    pub fn notional')
    end = code.index('    }', start)
    fixed = code[start:end].replace("        key: &'static str,\n", '')
    code = code[:start]+fixed.replace('serialize_field(key, n)', 'serialize_field("E", n)')+code[end:]
    code = code.replace('field_notional(&mut fields', 'notional(&mut fields')
    start = code.index('#[inline(always)]')
    code = code[:start]+code[code.index('#[inline(always)]', start+1):]
path.write_text(s[:a]+fields.replace('usize', 'u64')+s[b:]+'\n'+code)
PY
        RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --release --offline --locked -j 4 \
            --target-dir "$d/target" --bin named --manifest-path "$h/Cargo.toml" -- \
            -Cmetadata=state"$market"
    done
done
